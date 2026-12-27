from datetime import UTC, datetime, timedelta
from itertools import pairwise
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.contracts.enums import BatchStatus, ModelState
from app.modules.alerts.models import Alert
from app.modules.alerts.service import raise_or_update_alert
from app.modules.detection.models import ModelVersion
from app.modules.devices.models import Device
from app.modules.incidents.service import promote_if_needed
from app.modules.ingest.models import IngestBatch
from tests.core.support import (
    API,
    Person,
    add_device,
    add_finding,
    assert_error,
    audit_rows,
    risk_of,
)


def add_alert(db: Session, device: Device, score: float, entity: str = "a") -> Alert:
    alert = raise_or_update_alert(db, add_finding(db, device, entity=entity), risk_of(score))
    promote_if_needed(db, alert)
    db.commit()
    return alert


def test_health_is_public_and_says_little(anonymous: TestClient) -> None:
    response = anonymous.get(f"{API}/health")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})


def test_overview_counts_only_what_the_caller_may_see(
    user: Person, analyst: Person, db: Session
) -> None:
    now = datetime.now(UTC)
    mine = add_device(db, owner_id=user.id, last_seen_at=now)
    other = add_device(db, last_seen_at=now - timedelta(hours=1))
    add_alert(db, mine, 32.0)
    add_alert(db, other, 57.0)
    closed = add_alert(db, other, 10.0, "b")
    body = {"status": "closed", "verdict": "benign_expected"}
    assert analyst.client.patch(f"{API}/alerts/{closed.id}", json=body).status_code == 200

    overview = analyst.client.get(f"{API}/overview").json()
    assert overview["open_alerts_by_risk_level"] == [
        {"risk_level": "LOW", "count": 0},
        {"risk_level": "MEDIUM", "count": 1},
        {"risk_level": "HIGH", "count": 1},
        {"risk_level": "CRITICAL", "count": 0},
    ]
    assert (overview["devices_total"], overview["devices_online"]) == (2, 1)
    assert overview["open_incidents"] == 1
    assert [a["risk_score"] for a in overview["recent_alerts"]] == [10.0, 57.0, 32.0]
    assert all(alert["synthetic"] for alert in overview["recent_alerts"])

    own = user.client.get(f"{API}/overview").json()
    assert [level["count"] for level in own["open_alerts_by_risk_level"]] == [0, 1, 0, 0]
    assert (own["devices_total"], own["devices_online"], own["open_incidents"]) == (1, 1, 0)
    assert len(own["recent_alerts"]) == 1
    assert sum(point["count"] for point in own["alert_trend"]) == 1


def test_alert_trend_has_24_hours_without_gaps(analyst: Person, db: Session) -> None:
    device = add_device(db)
    old, ancient = add_alert(db, device, 10.0, "a"), add_alert(db, device, 10.0, "b")
    this_hour = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    for alert, hours in ((old, 5), (ancient, 24)):
        moved = this_hour - timedelta(hours=hours) + timedelta(minutes=30)
        db.execute(update(Alert).where(Alert.id == alert.id).values(created_at=moved))
    db.commit()
    trend = analyst.client.get(f"{API}/overview").json()["alert_trend"]
    starts = [datetime.fromisoformat(point["hour_start"]) for point in trend]
    assert len(starts) == 24
    assert {b - a for a, b in pairwise(starts)} == {timedelta(hours=1)}
    assert [point["count"] for point in trend if point["count"]] == [1]
    assert trend[-6]["count"] == 1


def test_recent_alerts_are_the_newest_10(analyst: Person, db: Session) -> None:
    device = add_device(db)
    for index in range(12):
        add_alert(db, device, float(index), str(index))
    recent = analyst.client.get(f"{API}/overview").json()["recent_alerts"]
    assert [alert["risk_score"] for alert in recent] == [float(i) for i in range(11, 1, -1)]


def add_batch(db: Session, device: Device, status: BatchStatus, seconds_ago: int = 0) -> None:
    received_at = datetime.now(UTC) - timedelta(seconds=seconds_ago)
    batch = IngestBatch(
        device_id=device.id,
        batch_id=uuid4(),
        schema_version="1.0",
        event_count=1,
        sent_at=received_at,
        received_at=received_at,
        status=status,
    )
    db.add(batch)
    db.commit()


def test_detection_status_without_data(user: Person) -> None:
    body = user.client.get(f"{API}/detection/status").json()
    assert (body["model_state"], body["model"]) == ("unavailable", None)
    assert body["queue"] == {"queued": 0, "running": 0, "dead": 0, "oldest_queued_seconds": None}
    assert len(body["rules"]) == 12
    assert {rule["state"] for rule in body["rules"]} == {"blind"}


def test_detection_status(analyst: Person, db: Session) -> None:
    health = {"collectors": [{"name": "Security", "health": "ok"}]}
    device = add_device(db, agent_health=health)
    add_device(db)  # no heartbeat yet
    revoked = add_device(db, agent_health=health)
    db.execute(update(Device).where(Device.id == revoked.id).values(status="revoked"))
    for status, age in (
        (BatchStatus.QUEUED, 90),
        (BatchStatus.QUEUED, 5),
        (BatchStatus.RUNNING, 500),
        (BatchStatus.DEAD, 900),
        (BatchStatus.DONE, 900),
    ):
        add_batch(db, device, status, age)
    db.add(
        ModelVersion(
            name="host-window",
            version="3",
            algorithm="IsolationForest",
            state=ModelState.PROVISIONAL,
            feature_schema={},
            params={},
            metrics={},
            calibration=[],
            artifact_path="x",
            artifact_sha256="x",
            sklearn_version="1.10.0",
            trained_at=datetime.now(UTC),
            is_active=True,
        )
    )
    db.commit()
    body = analyst.client.get(f"{API}/detection/status").json()
    assert (body["model_state"], body["model"]["version"]) == ("provisional", "3")
    queue = body["queue"]
    assert (queue["queued"], queue["running"], queue["dead"]) == (2, 1, 1)
    assert 90 <= queue["oldest_queued_seconds"] < 100
    rules = {rule["rule_id"]: rule for rule in body["rules"]}
    logon, defender = rules["TL-AUTH-001"], rules["TL-DEF-001"]
    assert (logon["state"], logon["active_devices"], logon["blind_devices"]) == ("active", 1, 1)
    assert (defender["state"], defender["blind_devices"]) == ("blind", 2)


def test_audit_log_is_for_administrators(
    administrator: Person, analyst: Person, user: Person, db: Session
) -> None:
    for person in (analyst, user):
        assert_error(person.client.get(f"{API}/audit-log"), 403, "forbidden")
    first = administrator.client.get(f"{API}/audit-log?limit=2").json()
    assert [entry["action"] for entry in first["items"]] == ["access.denied", "access.denied"]
    rest = administrator.client.get(f"{API}/audit-log?cursor={first['next_cursor']}").json()
    assert [entry["action"] for entry in rest["items"]] == ["auth.login"] * 3
    assert rest["next_cursor"] is None
    assert len(audit_rows(db, "access.denied")) == 2
