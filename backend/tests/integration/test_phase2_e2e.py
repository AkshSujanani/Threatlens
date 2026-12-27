"""Phase 2 end-to-end integration tests across Agent 1, Agent 2, and Agent 3 outputs.

Runs against the real FastAPI app as `tl_app`, real PostgreSQL 18.7, the real Worker
(no fake PlatformServices), and the actual simulator JSONL scenarios in `sample-data/`.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import DeviceKind, MlStatus, ModelState, RiskLevel
from app.core.db import get_sessionmaker
from app.core.models import AuditLog
from app.modules.detection.pipeline import PlatformServices
from app.modules.detection.training import train_model
from app.modules.detection.windows import close_windows
from app.modules.devices.coverage import RULES
from app.worker import Worker
from tests.core.support import API, CSRF_HEADERS, Person

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_DATA = REPO_ROOT / "sample-data"
RULES_DIR = REPO_ROOT / "backend" / "app" / "modules" / "detection" / "rules"


def _enrol_simulator(admin: Person, anonymous: TestClient, hostname: str) -> tuple[str, str]:
    tok = admin.client.post(
        f"{API}/devices/enrolment-tokens",
        json={"kind": DeviceKind.SIMULATOR.value},
        headers=CSRF_HEADERS,
    )
    assert tok.status_code == 201, tok.text
    token = tok.json()["token"]

    enrol = anonymous.post(
        f"{API}/agent/enrol",
        json={
            "token": token,
            "hostname": hostname,
            "os_version": "Windows 11 Simulator",
            "agent_version": "0.1.0-dev",
            "consent_version": "1.0",
        },
    )
    assert enrol.status_code == 200, enrol.text
    data = enrol.json()
    return data["device_id"], data["credential"]


def _load_scenario(name: str, shift_to: datetime | None = None) -> list[dict[str, Any]]:
    lines = (SAMPLE_DATA / f"{name}.jsonl").read_text().splitlines()
    events = [json.loads(line) for line in lines if line.strip()]
    if shift_to is not None and events:
        parsed = [datetime.fromisoformat(ev["occurred_at"].replace("Z", "+00:00")) for ev in events]
        delta = shift_to - max(parsed)
        for ev, ts in zip(events, parsed, strict=True):
            ev["occurred_at"] = (ts + delta).astimezone(UTC).isoformat().replace("+00:00", "Z")
    return events


def _ingest_and_run(
    anonymous: TestClient, credential: str, events: list[dict[str, Any]]
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {credential}"}
    accepted: list[str] = []
    duplicates: list[str] = []
    rejected: list[dict[str, Any]] = []
    for start in range(0, len(events), 500):
        chunk = events[start : start + 500]
        payload = {
            "schema_version": "1.0",
            "batch_id": str(uuid4()),
            "sent_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "events": chunk,
        }
        res = anonymous.post(f"{API}/agent/events", json=payload, headers=headers)
        assert res.status_code == 200, res.text
        body = res.json()
        accepted.extend(body["accepted"])
        duplicates.extend(body["duplicates"])
        rejected.extend(body["rejected"])
    worker = Worker(get_sessionmaker())
    while worker.step():
        pass
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}


def test_coverage_table_matches_yaml_rules() -> None:
    yaml_rules: dict[str, dict[str, Any]] = {}
    for path in sorted(RULES_DIR.glob("*.y*ml")):
        doc = yaml.safe_load(path.read_text())
        yaml_rules[doc["id"]] = doc

    assert len(yaml_rules) == 12
    assert {r.rule_id for r in RULES} == set(yaml_rules)
    for info in RULES:
        doc = yaml_rules[info.rule_id]
        assert info.severity.value == doc["level"], info.rule_id
        assert info.title == doc["title"], info.rule_id


def test_ac1_brute_force_success(
    administrator: Person,
    analyst: Person,
    anonymous: TestClient,
) -> None:
    dev_bf, cred_bf = _enrol_simulator(administrator, anonymous, "SIM-BF-01")
    res_bf = _ingest_and_run(anonymous, cred_bf, _load_scenario("brute_force_success"))
    assert res_bf["rejected"] == []

    alerts_bf = {
        a["rule_id"]: a
        for a in analyst.client.get(f"{API}/alerts", params={"device_id": dev_bf}).json()["items"]
    }
    assert set(alerts_bf) == {"TL-AUTH-001", "TL-AUTH-003"}
    assert alerts_bf["TL-AUTH-001"]["risk_score"] == 44.0
    assert alerts_bf["TL-AUTH-003"]["risk_score"] == 58.2
    inc_001 = alerts_bf["TL-AUTH-001"]["incident_number"]
    inc_003 = alerts_bf["TL-AUTH-003"]["incident_number"]
    assert inc_001 == inc_003
    assert inc_003 is not None

    incidents = analyst.client.get(f"{API}/incidents").json()["items"]
    assert len(incidents) == 1
    assert incidents[0]["risk_level"] == "HIGH"
    assert incidents[0]["risk_score"] == 58.2


def test_ac2_persistence(
    administrator: Person,
    analyst: Person,
    anonymous: TestClient,
) -> None:
    dev_p, cred_p = _enrol_simulator(administrator, anonymous, "SIM-PERSIST-01")
    res_p = _ingest_and_run(anonymous, cred_p, _load_scenario("persistence"))
    assert res_p["rejected"] == []

    alerts_p = analyst.client.get(f"{API}/alerts", params={"device_id": dev_p}).json()["items"]
    assert len(alerts_p) == 4
    inc_nums = {a["incident_number"] for a in alerts_p}
    assert len(inc_nums) == 1
    assert None not in inc_nums

    incidents = analyst.client.get(f"{API}/incidents").json()["items"]
    assert len(incidents) == 1
    assert incidents[0]["risk_level"] == "HIGH"
    assert incidents[0]["risk_score"] == 65.5


def test_ac3_5_7_8_and_security_gates(
    db: Session,
    administrator: Person,
    analyst: Person,
    user: Person,
    anonymous: TestClient,
) -> None:
    # AC 3: log_clearing -> 1 alert at 57.0 and 1 incident
    dev_log, cred_log = _enrol_simulator(administrator, anonymous, "SIM-LOG-01")
    events_log = _load_scenario("log_clearing")
    res = _ingest_and_run(anonymous, cred_log, events_log)
    assert res["rejected"] == []
    assert len(res["accepted"]) == len(events_log)

    alerts_log = analyst.client.get(f"{API}/alerts", params={"device_id": dev_log}).json()["items"]
    assert len(alerts_log) == 1
    assert alerts_log[0]["rule_id"] == "TL-LOG-001"
    assert alerts_log[0]["risk_score"] == 57.0
    assert alerts_log[0]["risk_level"] == RiskLevel.HIGH.value

    inc_log = analyst.client.get(f"{API}/incidents").json()["items"]
    assert len(inc_log) == 1
    assert inc_log[0]["risk_score"] == 57.0

    # AC 5: resending identical batch produces duplicates & zero new alerts
    resend = _ingest_and_run(anonymous, cred_log, events_log)
    assert resend["accepted"] == []
    assert len(resend["duplicates"]) == len(events_log)
    assert (
        len(analyst.client.get(f"{API}/alerts", params={"device_id": dev_log}).json()["items"]) == 1
    )

    # AC 7: breakdown sums exactly to risk_score, severity & risk_level distinct
    detail = analyst.client.get(f"{API}/alerts/{alerts_log[0]['id']}").json()
    bd = detail["risk_breakdown"]
    total = round(
        bd["rule"] + bd["anomaly"] + bd["relationships"] + bd["context"] + bd["mitigation"], 1
    )
    assert total == detail["risk_score"]
    assert detail["severity"] == "high"
    assert detail["risk_level"] == "HIGH"
    assert detail["ml_status"] in {s.value for s in MlStatus}
    assert detail["ml"] is None
    assert detail["evidence_events"] is not None

    # AC 8: analyst state machine transitions, illegal move & stale version -> 409, audited
    inc_id = inc_log[0]["id"]
    inc_v = inc_log[0]["version"]
    assert (
        analyst.client.patch(
            f"{API}/incidents/{inc_id}",
            json={"state": "resolved", "version": inc_v},
            headers=CSRF_HEADERS,
        ).status_code
        == 409
    )

    ok_move = analyst.client.patch(
        f"{API}/incidents/{inc_id}",
        json={"state": "investigating", "version": inc_v, "assign_to_me": True},
        headers=CSRF_HEADERS,
    )
    assert ok_move.status_code == 200
    assert ok_move.json()["state"] == "investigating"
    assert ok_move.json()["version"] == inc_v + 1

    assert (
        analyst.client.patch(
            f"{API}/incidents/{inc_id}",
            json={"state": "contained", "version": inc_v},
            headers=CSRF_HEADERS,
        ).status_code
        == 409
    )
    assert db.scalars(select(AuditLog).where(AuditLog.action == "incident.update")).first()

    # Security checks: user role 404 on unowned device, CSRF check, gzip 415, logout revocation
    assert user.client.get(f"{API}/devices/{dev_log}").status_code == 404
    assert (
        user.client.post(
            f"{API}/auth/logout",
            headers={"X-ThreatLens-CSRF": "0", "Origin": "https://evil.example"},
        ).status_code
        == 403
    )
    old_cookie = dict(user.client.cookies)
    assert user.client.post(f"{API}/auth/logout", headers=CSRF_HEADERS).status_code == 204
    assert user.client.get(f"{API}/auth/me").status_code == 401
    assert anonymous.get(f"{API}/auth/me", cookies=old_cookie).status_code == 401

    gzip_res = anonymous.post(
        f"{API}/agent/events",
        content=b"{}",
        headers={
            "Authorization": f"Bearer {cred_log}",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
    )
    assert gzip_res.status_code == 415


def test_ac4_noisy_benign_and_baseline_no_high_alerts(
    administrator: Person,
    analyst: Person,
    anonymous: TestClient,
) -> None:
    for scenario in ("noisy_benign", "baseline"):
        dev_b, cred_b = _enrol_simulator(administrator, anonymous, f"SIM-{scenario.upper()}")
        res_b = _ingest_and_run(anonymous, cred_b, _load_scenario(scenario))
        assert res_b["rejected"] == []
        alerts_b = analyst.client.get(f"{API}/alerts", params={"device_id": dev_b}).json()["items"]
        assert all(a["risk_level"] not in {"HIGH", "CRITICAL"} for a in alerts_b), alerts_b


def test_ac6_ml_unavailable_then_train_synthetic_provisional(
    administrator: Person,
    anonymous: TestClient,
    tmp_path: Path,
) -> None:
    status = administrator.client.get(f"{API}/detection/status").json()
    assert status["model_state"] == "unavailable"

    _dev_id, cred = _enrol_simulator(administrator, anonymous, "SIM-ML-01")
    past = datetime.now(UTC) - timedelta(hours=2)
    res = _ingest_and_run(anonymous, cred, _load_scenario("baseline", shift_to=past))
    assert res["rejected"] == []

    with get_sessionmaker().begin() as session:
        closed = close_windows(session, PlatformServices(), datetime.now(UTC))
        assert closed > 0
        model = train_model(session, tmp_path, synthetic=True, seed=42)
        assert model.state == ModelState.PROVISIONAL

    status_after = administrator.client.get(f"{API}/detection/status").json()
    assert status_after["model_state"] == "provisional"
