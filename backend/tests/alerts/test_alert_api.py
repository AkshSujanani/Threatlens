from datetime import timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from app.contracts.enums import FindingSource, MlStatus, ModelState, RelationshipType, Severity
from app.modules.alerts.models import Alert, AlertRelationship
from app.modules.alerts.service import raise_or_update_alert
from app.modules.detection.models import MlWindow, ModelVersion
from app.modules.devices.models import Device
from tests.core.support import (
    API,
    NOW,
    Person,
    add_device,
    add_finding,
    assert_error,
    audit_rows,
    risk_of,
)

CLOSE = {"status": "closed", "verdict": "false_positive"}


def add_alert(db: Session, device: Device, score: float = 32.0, **finding: Any) -> Alert:
    alert = raise_or_update_alert(db, add_finding(db, device, **finding), risk_of(score))
    db.commit()
    return alert


def get(person: Person, alert: Alert) -> dict[str, Any]:
    response = person.client.get(f"{API}/alerts/{alert.id}")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def patch(person: Person, alert: Alert, body: dict[str, Any]) -> Any:
    return person.client.patch(f"{API}/alerts/{alert.id}", json=body)


def test_detail_explains_the_alert(analyst: Person, db: Session) -> None:
    alert = add_alert(db, add_device(db), 45.0, events=2, severity=Severity.HIGH)
    body = get(analyst, alert)
    # A high severity rule on a default asset is a MEDIUM risk, so both are shown.
    assert (body["severity"], body["risk_level"], body["risk_score"]) == ("high", "MEDIUM", 45.0)
    assert set(body["risk_breakdown"]) == {
        "rule", "anomaly", "relationships", "context", "mitigation",
    }  # fmt: skip
    assert sum(body["risk_breakdown"].values()) == pytest.approx(body["risk_score"])
    assert (body["rule_id"], body["ml_status"], body["ml"]) == ("TL-AUTH-001", "pending", None)
    assert body["synthetic"] is True
    [finding] = body["findings"]
    assert finding["attack_techniques"] == ["T1110.001"]
    assert finding["evidence"] == {"target_user": "secret-target"}
    assert len(body["evidence_events"]) == 2
    assert body["evidence_events"][0]["payload"]["target_user"]["name"] == "secret-target"
    for part in ("SIM-WIN-01", "2 events", "TL-AUTH-001", "T1110.001", "MEDIUM at 45.0"):
        assert part in body["explanation"]


def test_user_gets_no_raw_events(user: Person, db: Session) -> None:
    alert = add_alert(db, add_device(db, owner_id=user.id))
    body = get(user, alert)
    assert body["evidence_events"] is None
    assert [finding["evidence"] for finding in body["findings"]] == [None]
    assert "secret-target" not in str(body)
    assert "192.0.2.10" not in str(body)


def test_user_sees_only_alerts_of_owned_devices(user: Person, analyst: Person, db: Session) -> None:
    mine = add_alert(db, add_device(db, owner_id=user.id))
    other = add_alert(db, add_device(db))
    listed = user.client.get(f"{API}/alerts").json()["items"]
    assert [item["id"] for item in listed] == [str(mine.id)]
    for alert_id in (other.id, uuid4()):
        assert_error(user.client.get(f"{API}/alerts/{alert_id}"), 404, "not_found")
    assert user.client.get(f"{API}/alerts?device_id={other.device_id}").json()["items"] == []
    assert len(analyst.client.get(f"{API}/alerts").json()["items"]) == 2


def test_relationships_name_the_other_alert(user: Person, analyst: Person, db: Session) -> None:
    device = add_device(db, owner_id=user.id)
    first = add_alert(db, device, title="First")
    second = add_alert(db, device, rule_id="TL-AUTH-003", title="Second")
    foreign = add_alert(db, add_device(db, hostname="foreign"), title="Foreign")
    for other, kind in ((second, RelationshipType.VERIFIED), (foreign, RelationshipType.INFERRED)):
        db.add(
            AlertRelationship(
                from_alert_id=other.id,
                to_alert_id=first.id,
                type=kind,
                basis="sequence",
                evidence_event_ids=[1, 2],
                created_by_rule="TL-AUTH-003",
            )
        )
    db.commit()
    links = get(analyst, first)["relationships"]
    assert [(link["related_alert_title"], link["type"]) for link in links] == [
        ("Second", "verified"), ("Foreign", "inferred"),
    ]  # fmt: skip
    assert links[0]["evidence_event_ids"] == [1, 2]
    [back] = get(analyst, second)["relationships"]
    assert back["related_alert_title"] == "First"
    # The user does not own the foreign device, so its alert stays hidden.
    [visible] = get(user, first)["relationships"]
    assert (visible["related_alert_title"], visible["evidence_event_ids"]) == ("Second", [])


def test_ml_explanation_uses_the_scored_window(analyst: Person, db: Session) -> None:
    device = add_device(db)
    finding = add_finding(db, device, rule_id=None, severity=Severity.INFORMATIONAL)
    assert finding.source is FindingSource.ML
    alert = raise_or_update_alert(
        db, finding, risk_of(24.0, rule_id=None, ml_status=MlStatus.PROVISIONAL)
    )
    model = ModelVersion(
        name="host-window",
        version="1",
        algorithm="IsolationForest",
        state=ModelState.PROVISIONAL,
        feature_schema={},
        params={},
        metrics={},
        calibration=[],
        artifact_path="x",
        artifact_sha256="x",
        sklearn_version="1.10.0",
        trained_at=NOW,
        is_active=True,
    )
    db.add(model)
    db.flush()
    start = NOW - timedelta(minutes=5)
    window = MlWindow(
        device_id=device.id,
        window_start=start,
        window_end=start + timedelta(minutes=15),
        features={
            "failed_logons": {"value": 23, "usual_low": 0, "usual_high": 2},
            "net_connections": 4,
        },
    )
    db.add(window)
    db.commit()
    assert get(analyst, alert)["ml"] is None  # the window has no score yet
    window.raw_score, window.p, window.model_version_id = 0.61, 0.995, model.id
    db.commit()
    ml = get(analyst, alert)["ml"]
    assert (ml["p"], ml["model_version"]) == (0.995, "1")
    assert {f["name"]: f["outside_usual_range"] for f in ml["features"]} == {
        "failed_logons": True, "net_connections": False,
    }  # fmt: skip


def test_list_filters_and_pages(analyst: Person, db: Session) -> None:
    device = add_device(db)
    alerts = [
        add_alert(db, device, score, entity=str(score), severity=severity)
        for score, severity in ((10.0, Severity.LOW), (32.0, Severity.HIGH), (80.0, Severity.HIGH))
    ]
    assert patch(analyst, alerts[0], CLOSE).status_code == 200

    def found(query: str) -> list[float]:
        items = analyst.client.get(f"{API}/alerts?{query}").json()["items"]
        return [item["risk_score"] for item in items]

    assert found("") == [80.0, 32.0, 10.0]
    assert found("status=closed") == [10.0]
    assert found("severity=high") == [80.0, 32.0]
    assert found("risk_level=CRITICAL") == [80.0]
    page = analyst.client.get(f"{API}/alerts?limit=2").json()
    assert found(f"limit=2&cursor={page['next_cursor']}") == [10.0]


def test_closing_needs_a_verdict(analyst: Person, db: Session) -> None:
    alert = add_alert(db, add_device(db))
    assert_error(patch(analyst, alert, {"status": "closed"}), 422, "validation_error")
    body = patch(analyst, alert, {**CLOSE, "note": "Known scanner"}).json()
    assert (body["status"], body["verdict"], body["note"]) == (
        "closed", "false_positive", "Known scanner",
    )  # fmt: skip
    closed_at = body["closed_at"]
    assert closed_at is not None
    [row] = audit_rows(db, "alert.update")
    assert (row.actor_id, row.target_id) == (str(analyst.id), str(alert.id))
    assert row.detail == {
        "from": "open", "to": "closed", "verdict": "false_positive", "note_changed": True,
    }  # fmt: skip

    # A corrected verdict does not restart the 60 minutes.
    body = patch(analyst, alert, {"status": "closed", "verdict": "benign_expected"}).json()
    assert (body["verdict"], body["closed_at"]) == ("benign_expected", closed_at)


def test_reopening_counts_suppressed_hits(analyst: Person, db: Session) -> None:
    device = add_device(db)
    alert = add_alert(db, device)
    patch(analyst, alert, CLOSE)
    db.rollback()
    add_alert(db, device, events=4)
    body = get(analyst, alert)
    assert (body["suppressed_count"], body["event_count"]) == (1, 1)
    body = patch(analyst, alert, {"status": "open"}).json()
    assert (body["status"], body["verdict"], body["closed_at"]) == ("open", None, None)
    assert body["event_count"] == 5


def test_reopening_conflicts_with_a_newer_alert(analyst: Person, db: Session) -> None:
    device = add_device(db)
    alert = add_alert(db, device)
    patch(analyst, alert, CLOSE)
    db.rollback()
    newer = add_alert(db, device, 60.0)
    assert newer.id != alert.id
    response = patch(analyst, alert, {"status": "acknowledged"})
    assert_error(response, 409, "group_already_open")
    assert get(analyst, alert)["status"] == "closed"


def test_user_role_cannot_change_alerts(user: Person, analyst: Person, db: Session) -> None:
    alert = add_alert(db, add_device(db, owner_id=user.id))
    assert_error(patch(user, alert, CLOSE), 403, "forbidden")
    response = analyst.client.patch(f"{API}/alerts/{uuid4()}", json=CLOSE)
    assert_error(response, 404, "not_found")
