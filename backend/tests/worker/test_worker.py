from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.contracts.enums import BatchStatus, MlStatus, RiskSubject
from app.contracts.ingest import EventBatch
from app.contracts.pipeline import RiskResult, make_group_key
from app.core.security import CurrentAgent
from app.models import (
    Alert,
    AlertFinding,
    AlertRelationship,
    Finding,
    FindingEvent,
    Incident,
    IngestBatch,
    MlWindow,
    RiskScore,
)
from app.modules.detection.features import FEATURES
from app.modules.detection.ml_scorer import fit
from app.modules.detection.pipeline import PlatformServices
from app.modules.detection.windows import close_windows
from app.modules.ingest.service import store
from app.worker import Worker, claim, rebuild
from tests.ingest.support import agent, envelope, event

AT = datetime(2025, 1, 1, 10, tzinfo=UTC)


def raise_alert(db: Session, finding: Finding, risk: RiskResult) -> Alert:
    key = make_group_key(finding.rule_id, finding.device_id, finding.entity)
    alert = db.scalar(select(Alert).where(Alert.group_key == key))
    if not alert:
        alert = Alert(
            device_id=finding.device_id,
            group_key=key,
            rule_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity,
            first_seen=finding.first_seen,
        )
        db.add(alert)
    alert.risk_score = risk.score
    alert.risk_level = risk.level
    alert.ml_status = risk.inputs.ml_status
    alert.last_seen = max(alert.last_seen or finding.last_seen, finding.last_seen)
    db.flush()
    db.merge(AlertFinding(alert_id=alert.id, finding_id=finding.id))
    return alert


def promote(db: Session, alert: Alert) -> Incident | None:
    return None


SERVICES = PlatformServices(raise_alert, promote)


def queue(db: Session, who: CurrentAgent, *events: dict[str, Any]) -> None:
    result = store(db, EventBatch.model_validate(envelope(*events)), who)
    assert len(result.accepted) == len(events)
    db.commit()


def test_stale_lease_rollback_and_retry(sessions: sessionmaker[Session]) -> None:
    def crash(db: Session, alert: Alert) -> Incident | None:
        db.flush()
        raise RuntimeError("crash after flush")

    with sessions() as db:
        queue(db, agent(db), event("4720", AT))
    worker = Worker(sessions, PlatformServices(raise_alert, crash))
    with pytest.raises(RuntimeError, match="crash after flush"):
        worker.step()
    assert worker.state is None
    with sessions.begin() as db:
        assert db.scalar(select(Finding)) is db.scalar(select(Alert)) is None
        assert claim(db) is None
        row = db.scalars(select(IngestBatch)).one()
        assert row.status == "running" and row.attempts == 1
        row.lease_until = AT
    recovered = Worker(sessions, SERVICES)
    assert recovered.step()
    assert not recovered.step()
    with sessions.begin() as db:
        assert db.scalars(select(Finding)).one().event_count == 1
        assert db.scalars(select(Alert)).one().risk_score == 28.0
        assert db.scalars(select(IngestBatch)).one().attempts == 2
        assert db.scalars(select(FindingEvent)).one().event_id
        # Even forcibly replaying an already committed batch adds no duplicate.
        db.scalars(select(IngestBatch)).one().status = BatchStatus.QUEUED
    assert recovered.step()
    with sessions() as db:
        assert db.scalars(select(Finding)).one().id
        assert db.scalars(select(Alert)).one().id
        assert db.scalars(
            select(RiskScore).where(RiskScore.subject_type == RiskSubject.ALERT)
        ).one()


def test_dead_skipped(sessions: sessionmaker[Session]) -> None:
    with sessions() as db:
        queue(db, agent(db), event("1102", AT))
        db.scalars(select(IngestBatch)).one().attempts = 3
        db.commit()
    assert Worker(sessions, SERVICES).step()
    with sessions() as db:
        assert db.scalars(select(IngestBatch)).one().status == "dead"
        assert db.scalar(select(Finding)) is None


def test_restart_replay_and_sequence(sessions: sessionmaker[Session]) -> None:
    with sessions() as db:
        who = agent(db)
        queue(
            db,
            who,
            *[event("4625", AT + timedelta(seconds=30 * i)) for i in range(10)],
            event("4672", AT + timedelta(minutes=18)),
        )
    assert Worker(sessions, SERVICES).step()
    with sessions() as db:
        state = rebuild(db)
        assert state.watermarks[who.device_id] == AT + timedelta(minutes=18)
        queue(db, who, event("4624", AT + timedelta(minutes=19)))
    assert Worker(sessions, SERVICES).step()
    with sessions() as db:
        assert set(db.scalars(select(Finding.rule_id))) == {"TL-AUTH-001", "TL-AUTH-003"}
        link = db.scalars(select(AlertRelationship)).one()
        assert link.type == "verified" and link.basis == "sequence"
        assert len(link.evidence_event_ids) == 2
        assert link.created_by_rule == "TL-AUTH-003"


def test_pending_close_and_rescore(sessions: sessionmaker[Session], tmp_path: Path) -> None:
    with sessions() as db:
        model = fit(
            [(AT - timedelta(days=i + 1), dict.fromkeys(FEATURES, float(i))) for i in range(10)],
            True,
            tmp_path,
        )
        db.add(model)
        queue(db, agent(db), event("1102", AT))
    assert Worker(sessions, SERVICES).step()
    with sessions.begin() as db:
        alert = db.scalars(select(Alert)).one()
        assert alert.ml_status == MlStatus.PENDING
        assert close_windows(db, SERVICES, AT + timedelta(minutes=14)) == 0
        assert close_windows(db, SERVICES, AT + timedelta(minutes=15)) == 1
        window = db.scalars(select(MlWindow)).one()
        assert window.model_version_id == model.id
        assert set(window.features["failed_logons"]) == {"value", "usual_low", "usual_high"}
        assert alert.ml_status.value == "provisional"
        assert close_windows(db, SERVICES, AT + timedelta(hours=1)) == 0
        scores = db.scalars(
            select(RiskScore).where(RiskScore.subject_id == alert.id).order_by(RiskScore.id)
        )
        assert [r.factors["inputs"]["ml_status"] for r in scores] == ["pending", "provisional"]
        assert db.scalars(select(AlertFinding)).one()


def test_service_pair_and_verified_relationships(sessions: sessionmaker[Session]) -> None:
    with sessions() as db:
        queue(
            db,
            agent(db),
            event("4697", AT),
            event("7045", AT + timedelta(seconds=60)),
            event("4720", AT),
            event("4732", AT),
            event("4698", AT),
        )
    assert Worker(sessions, SERVICES).step()
    with sessions() as db:
        assert db.scalars(select(Finding).where(Finding.rule_id == "TL-SVC-001")).one()
        links = db.scalars(select(AlertRelationship)).all()
        assert len(links) == 6 and all(edge.basis == "logon_id" for edge in links)


def test_training_and_ml_only(sessions: sessionmaker[Session], tmp_path: Path) -> None:
    from app.contracts.enums import DeviceKind
    from app.modules.detection.training import train_model

    with sessions() as db:
        who = agent(db, DeviceKind.SIMULATOR)
        for i in range(1, 401):
            start = AT - timedelta(minutes=i * 15)
            db.add(
                MlWindow(
                    device_id=who.device_id,
                    window_start=start,
                    window_end=start + timedelta(minutes=15),
                    features=dict.fromkeys(FEATURES, 0.0),
                )
            )
        model = train_model(db, tmp_path, synthetic=True)
        assert model.state == "provisional"
        queue(
            db,
            who,
            *[
                event("4625", AT + timedelta(minutes=i * 15)) | {"synthetic": True}
                for i in range(2)
            ],
        )
    assert Worker(sessions, SERVICES).step()
    with sessions.begin() as db:
        assert close_windows(db, SERVICES, AT + timedelta(hours=1)) == 2
        finding = db.scalars(select(Finding)).one()
        assert finding.source == "ml" and finding.severity == "informational"
        alert = db.scalars(select(Alert)).one()
        assert alert.risk_score <= 24
        score = db.scalars(select(RiskScore).where(RiskScore.subject_id == alert.id)).one()
        assert score.factors["inputs"]["severity"] is None
        assert score.factors["breakdown"]["rule"] == 0
        assert train_model(db, tmp_path, synthetic=True).metrics["samples"] == 402


def test_platform_history_is_not_duplicated(sessions: sessionmaker[Session]) -> None:
    """The platform may already have recorded history during each protocol call."""
    from app.modules.risk.history import append_alert, append_device, append_incident

    def raising(db: Session, finding: Finding, risk: RiskResult) -> Alert:
        alert = raise_alert(db, finding, risk)
        append_alert(db, alert, risk)
        append_device(db, alert.device_id)
        return alert

    def promoting(db: Session, alert: Alert) -> Incident:
        incident = Incident(
            title=alert.title, risk_score=alert.risk_score, risk_level=alert.risk_level
        )
        db.add(incident)
        db.flush()
        alert.incident_id = incident.id
        append_incident(db, incident)
        return incident

    with sessions() as db:
        queue(db, agent(db), event("1102", AT))
    assert Worker(sessions, PlatformServices(raising, promoting)).step()
    with sessions() as db:
        history = db.scalars(select(RiskScore)).all()
        assert len(history) == 3
        assert {row.subject_type for row in history} == set(RiskSubject)
        assert all(row.score == 57.0 for row in history)


def test_backfill_preserves_latest_status_and_inferred_link(
    sessions: sessionmaker[Session],
) -> None:
    with sessions() as db:
        who = agent(db)
        queue(db, who, event("1102", AT), event("7045", AT))
    worker = Worker(sessions, SERVICES)
    assert worker.step()
    with sessions.begin() as db:
        assert close_windows(db, SERVICES, AT + timedelta(minutes=15)) == 1
        link = db.scalars(select(AlertRelationship)).one()
        assert link.type == "inferred" and link.basis == "same_device_30m"
    with sessions() as db:
        queue(db, who, event("1102", AT - timedelta(hours=1)))
    assert worker.step()
    with sessions.begin() as db:
        assert close_windows(db, SERVICES, AT + timedelta(minutes=15)) == 1
        alert = db.scalars(select(Alert).where(Alert.rule_id == "TL-LOG-001")).one()
        assert alert.ml_status == MlStatus.UNAVAILABLE and alert.last_seen == AT
