"""Grouping (R20) and suppression (R21), called the way the worker calls them."""

from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, MlStatus, RiskLevel, RiskSubject, Verdict
from app.modules.alerts.models import Alert, AlertFinding
from app.modules.alerts.service import raise_or_update_alert
from app.modules.detection.models import Finding, FindingEvent
from app.modules.risk.models import RiskScore
from tests.core.support import NOW, add_device, add_finding, risk_of


def close(db: Session, alert: Alert, minutes_ago: float) -> None:
    now = db.scalars(select(func.now())).one()
    alert.status = AlertStatus.CLOSED
    alert.verdict = Verdict.BENIGN_EXPECTED
    alert.closed_at = now - timedelta(minutes=minutes_ago)
    db.commit()


def count(db: Session, model: type[Alert | AlertFinding | Finding]) -> int:
    return db.scalars(select(func.count()).select_from(model)).one()


def scores(db: Session, subject: RiskSubject, subject_id: UUID) -> list[float]:
    query = select(RiskScore.score).where(
        RiskScore.subject_type == subject, RiskScore.subject_id == subject_id
    )
    return list(db.scalars(query.order_by(RiskScore.id)))


def test_new_finding_opens_an_alert(db: Session) -> None:
    device = add_device(db)
    finding = add_finding(db, device, events=3)
    alert = raise_or_update_alert(db, finding, risk_of(32.0))
    assert alert.group_key == f"TL-AUTH-001:{device.id}:alice"
    assert (alert.status, alert.event_count, alert.suppressed_count) == ("open", 3, 0)
    assert (alert.risk_score, alert.risk_level, alert.ml_status) == (32.0, "MEDIUM", "pending")
    assert (alert.first_seen, alert.last_seen) == (finding.first_seen, finding.last_seen)
    assert scores(db, RiskSubject.ALERT, alert.id) == [32.0]
    assert scores(db, RiskSubject.DEVICE, device.id) == [32.0]


def test_it_never_commits(db: Session) -> None:
    device = add_device(db)
    raise_or_update_alert(db, add_finding(db, device), risk_of(32.0))
    db.rollback()
    assert count(db, Alert) == 0
    assert count(db, Finding) == 0


def test_repeats_join_the_open_alert(db: Session) -> None:
    device = add_device(db)
    first = raise_or_update_alert(db, add_finding(db, device, events=2), risk_of(32.0))
    first.status = AlertStatus.ACKNOWLEDGED
    db.commit()
    later = add_finding(db, device, events=3, at=NOW + timedelta(minutes=5))
    # An event that both findings use as evidence counts once.
    shared = db.scalars(select(FindingEvent.event_id).order_by(FindingEvent.event_id)).first()
    db.add(FindingEvent(finding_id=later.id, event_id=shared))
    second = raise_or_update_alert(db, later, risk_of(44.0))
    assert second.id == first.id
    assert second.status is AlertStatus.ACKNOWLEDGED
    assert second.event_count == 5
    assert (second.risk_score, second.last_seen) == (44.0, later.last_seen)
    assert scores(db, RiskSubject.ALERT, first.id) == [32.0, 44.0]


def test_other_entities_rules_and_devices_get_their_own_alert(db: Session) -> None:
    device, other = add_device(db), add_device(db)
    for finding in (
        add_finding(db, device),
        add_finding(db, device, entity="bob"),
        add_finding(db, device, rule_id="TL-AUTH-003"),
        add_finding(db, device, rule_id=None),
        add_finding(db, other),
    ):
        raise_or_update_alert(db, finding, risk_of(32.0))
    assert count(db, Alert) == 5


def test_repeating_one_finding_changes_nothing(db: Session) -> None:
    device = add_device(db)
    finding = add_finding(db, device, events=2)
    first = raise_or_update_alert(db, finding, risk_of(32.0))
    again = raise_or_update_alert(db, finding, risk_of(32.0))
    assert again.id == first.id
    assert again.event_count == 2
    assert count(db, AlertFinding) == 1
    assert scores(db, RiskSubject.ALERT, first.id) == [32.0]


def test_the_same_finding_with_new_risk_rescores_the_alert(db: Session) -> None:
    device = add_device(db)
    finding = add_finding(db, device)
    alert = raise_or_update_alert(db, finding, risk_of(32.0))
    raise_or_update_alert(db, finding, risk_of(51.5, ml_status=MlStatus.READY))
    assert (alert.risk_score, alert.risk_level, alert.ml_status) == (51.5, "HIGH", "ready")
    assert scores(db, RiskSubject.ALERT, alert.id) == [32.0, 51.5]


@pytest.mark.parametrize("score", [32.0, 10.0, 49.9])
def test_same_or_lower_band_is_suppressed_for_60_minutes(db: Session, score: float) -> None:
    device = add_device(db)
    closed = raise_or_update_alert(db, add_finding(db, device), risk_of(32.0))
    close(db, closed, minutes_ago=59)
    hit = add_finding(db, device)
    for _ in range(2):  # a retry does not count twice
        returned = raise_or_update_alert(db, hit, risk_of(score))
        assert returned.id == closed.id
    assert (closed.status, closed.suppressed_count) == ("closed", 1)
    assert (closed.risk_score, closed.event_count) == (32.0, 1)
    assert count(db, Alert) == 1
    raise_or_update_alert(db, add_finding(db, device), risk_of(score))
    assert closed.suppressed_count == 2


def test_a_higher_band_opens_a_new_alert_inside_the_window(db: Session) -> None:
    device = add_device(db)
    closed = raise_or_update_alert(db, add_finding(db, device), risk_of(49.9))
    close(db, closed, minutes_ago=5)
    escalated = raise_or_update_alert(db, add_finding(db, device), risk_of(50.0))
    assert escalated.id != closed.id
    assert (escalated.status, escalated.risk_level) == ("open", RiskLevel.HIGH)
    assert closed.suppressed_count == 0
    # The escalation is now the open alert, so a lower hit joins it.
    assert raise_or_update_alert(db, add_finding(db, device), risk_of(32.0)).id == escalated.id


def test_after_60_minutes_a_new_alert_opens(db: Session) -> None:
    device = add_device(db)
    closed = raise_or_update_alert(db, add_finding(db, device), risk_of(32.0))
    close(db, closed, minutes_ago=60.1)
    assert raise_or_update_alert(db, add_finding(db, device), risk_of(32.0)).id != closed.id
