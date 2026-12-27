from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, IncidentState, RelationshipType, Verdict
from app.modules.alerts.models import Alert, AlertRelationship
from app.modules.alerts.service import raise_or_update_alert
from app.modules.devices.models import Device
from app.modules.incidents.models import Incident, IncidentTimelineEntry
from app.modules.incidents.service import promote_if_needed
from tests.core.support import NOW, add_device, add_finding, audit_rows, risk_of


def raised(
    db: Session,
    device: Device,
    score: float,
    rule_id: str = "TL-AUTH-001",
    entity: str = "alice",
    minutes: float = 0,
) -> Alert:
    finding = add_finding(
        db, device, rule_id=rule_id, entity=entity, at=NOW + timedelta(minutes=minutes)
    )
    return raise_or_update_alert(db, finding, risk_of(score))


def link(
    db: Session, a: Alert, b: Alert, kind: RelationshipType = RelationshipType.VERIFIED
) -> None:
    db.add(
        AlertRelationship(
            from_alert_id=a.id, to_alert_id=b.id, type=kind, basis="logon_id", evidence_event_ids=[]
        )
    )
    db.flush()


def test_risk_of_50_opens_an_incident(db: Session) -> None:
    device = add_device(db)
    assert promote_if_needed(db, raised(db, device, 49.9)) is None
    alert = raised(db, device, 50.0, entity="bob")
    incident = promote_if_needed(db, alert)
    assert incident is not None
    assert alert.incident_id == incident.id
    assert (incident.state, incident.version) == ("new", 1)
    assert (incident.risk_score, incident.risk_level) == (50.0, "HIGH")
    assert incident.title == "Repeated failed logons on SIM-WIN-01"
    kinds = db.scalars(select(IncidentTimelineEntry.kind).order_by(IncidentTimelineEntry.id))
    assert list(kinds) == ["created", "alert_added"]
    db.rollback()  # it never commits
    assert db.scalars(select(Incident)).all() == []
    assert audit_rows(db, "incident.create") == []


@pytest.mark.parametrize(
    ("scores", "rules", "kind", "minutes", "promoted"),
    [
        ((32.0, 20.0), ("A", "B"), "verified", 60, True),
        ((20.0, 32.0), ("A", "B"), "verified", 60, True),
        ((24.9, 20.0), ("A", "B"), "verified", 0, False),  # none is MEDIUM
        ((32.0, 32.0), ("A", "A"), "verified", 0, False),  # one rule
        ((32.0, 32.0), ("A", "B"), "inferred", 0, False),
        ((32.0, 32.0), ("A", "B"), None, 0, False),
        ((32.0, 32.0), ("A", "B"), "verified", 61, False),
    ],
)
def test_two_linked_alerts_from_different_rules(
    db: Session,
    scores: tuple[float, float],
    rules: tuple[str, str],
    kind: str | None,
    minutes: int,
    promoted: bool,
) -> None:
    device = add_device(db)
    first = raised(db, device, scores[0], rules[0], "x")
    second = raised(db, device, scores[1], rules[1], "y", minutes)
    if kind:
        link(db, second, first, RelationshipType(kind))
    incident = promote_if_needed(db, second)
    assert (incident is not None) is promoted
    if incident is not None:
        # Both alerts join, and the incident takes the highest risk.
        assert {first.incident_id, second.incident_id} == {incident.id}
        assert incident.risk_score == 32.0


def test_a_strong_alert_brings_its_related_alert_along(db: Session) -> None:
    """Acceptance criterion 1: brute force and the logon after it make one incident at 58.2."""
    device = add_device(db)
    failures = raised(db, device, 32.0)
    assert promote_if_needed(db, failures) is None
    success = raised(db, device, 58.2, "TL-AUTH-003", minutes=5)
    link(db, success, failures)
    incident = promote_if_needed(db, success)
    assert incident is not None
    failures = raised(db, device, 44.0, minutes=6)  # rescored now that it is linked
    assert promote_if_needed(db, failures) is incident
    assert failures.incident_id == incident.id
    assert (incident.risk_score, incident.risk_level) == (58.2, "HIGH")
    assert db.scalar(select(func.count()).select_from(Incident)) == 1


def test_later_alerts_join_the_active_incident_and_raise_its_risk(db: Session) -> None:
    device = add_device(db)
    first = promote_if_needed(db, raised(db, device, 57.0))
    second = promote_if_needed(db, raised(db, device, 76.0, "TL-PS-001"))
    assert first is not None
    assert second is first
    assert (first.risk_score, first.risk_level) == (76.0, "CRITICAL")
    assert first.version == 1  # an analyst's open page stays valid
    other_device = promote_if_needed(db, raised(db, add_device(db), 57.0))
    assert other_device is not first


def test_rescoring_a_member_updates_the_incident(db: Session) -> None:
    device = add_device(db)
    alert = raised(db, device, 57.0)
    incident = promote_if_needed(db, alert)
    assert incident is not None
    assert promote_if_needed(db, raised(db, device, 51.0)) is incident
    assert incident.risk_score == 51.0
    assert db.scalar(select(func.count()).select_from(IncidentTimelineEntry)) == 2


@pytest.mark.parametrize("state", [IncidentState.RESOLVED, IncidentState.FALSE_POSITIVE])
def test_closed_incidents_are_left_alone(db: Session, state: IncidentState) -> None:
    device = add_device(db)
    alert = raised(db, device, 57.0)
    closed = promote_if_needed(db, alert)
    assert closed is not None
    closed.state = state
    db.commit()
    assert promote_if_needed(db, raised(db, device, 80.0)) is None  # same alert, still a member
    assert (closed.state, closed.risk_score) == (state, 57.0)
    fresh = promote_if_needed(db, raised(db, device, 57.0, "TL-PS-001"))
    assert fresh is not None
    assert fresh is not closed


def test_an_incident_idle_for_24_hours_takes_no_new_alerts(db: Session) -> None:
    device = add_device(db)
    old = promote_if_needed(db, raised(db, device, 57.0))
    assert old is not None
    old.last_activity_at = db.scalars(select(func.now())).one() - timedelta(hours=24, minutes=1)
    db.flush()
    assert promote_if_needed(db, raised(db, device, 57.0, "TL-PS-001")) is not old


@pytest.mark.parametrize(
    ("sid", "joined"), [("S-1-5-21-1-2-3-1001", True), ("S-1-5-18", False), ("alice", False)]
)
def test_an_account_sid_joins_incidents_across_devices(db: Session, sid: str, joined: bool) -> None:
    first = promote_if_needed(db, raised(db, add_device(db), 57.0, "TL-PS-001", sid))
    second = promote_if_needed(db, raised(db, add_device(db), 57.0, "TL-ACCT-002", sid))
    assert (second is first) is joined


def test_a_suppressed_hit_promotes_nothing(db: Session) -> None:
    device = add_device(db)
    alert = raised(db, device, 57.0)
    now = db.scalars(select(func.now())).one()
    alert.status = AlertStatus.CLOSED
    alert.verdict = Verdict.BENIGN_EXPECTED
    alert.closed_at = now
    db.commit()
    assert promote_if_needed(db, raised(db, device, 57.0)) is None
    assert db.scalars(select(Incident)).all() == []
