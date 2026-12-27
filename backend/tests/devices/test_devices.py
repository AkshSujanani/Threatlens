from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from app.contracts.enums import DeviceKind, RuleState
from app.modules.alerts.service import raise_or_update_alert
from app.modules.devices.coverage import RULES, rule_coverage
from tests.core.support import (
    API,
    Person,
    add_device,
    add_finding,
    assert_error,
    audit_rows,
    risk_of,
)


def hostnames(person: Person, query: str = "") -> list[str]:
    response = person.client.get(f"{API}/devices{query}")
    assert response.status_code == 200, response.text
    return [item["hostname"] for item in response.json()["items"]]


def test_user_sees_only_owned_devices(user: Person, analyst: Person, db: Session) -> None:
    mine = add_device(db, hostname="mine", owner_id=user.id)
    other = add_device(db, hostname="analyst's", owner_id=analyst.id)
    unowned = add_device(db, hostname="unowned")
    assert hostnames(user) == ["mine"]
    assert hostnames(analyst) == ["unowned", "analyst's", "mine"]
    assert user.client.get(f"{API}/devices/{mine.id}").status_code == 200
    for hidden in (other.id, unowned.id, uuid4()):
        # Someone else's device and a missing one look the same.
        assert_error(user.client.get(f"{API}/devices/{hidden}"), 404, "not_found")


def test_pages_cover_every_device_once(analyst: Person, db: Session) -> None:
    for index in range(5):
        add_device(db, hostname=f"pc-{index}")
    seen, cursor = [], ""
    for _ in range(3):
        body = analyst.client.get(f"{API}/devices?limit=2{cursor}").json()
        seen += [item["hostname"] for item in body["items"]]
        cursor = f"&cursor={body['next_cursor']}"
    assert seen == ["pc-4", "pc-3", "pc-2", "pc-1", "pc-0"]
    assert body["next_cursor"] is None


@pytest.mark.parametrize("cursor", ["x", "!!!!", "bm90LWEtdXVpZA", "%C3%A9"])
def test_bad_cursor_is_a_422(analyst: Person, cursor: str) -> None:
    for resource in ("devices", "alerts", "incidents"):
        response = analyst.client.get(f"{API}/{resource}?cursor={cursor}")
        assert_error(response, 422, "invalid_cursor")


def test_filters(analyst: Person, administrator: Person, db: Session) -> None:
    add_device(db, hostname="sim")
    real = add_device(db, hostname="real", kind=DeviceKind.ENDPOINT)
    administrator.client.post(f"{API}/devices/{real.id}/revoke")
    assert hostnames(analyst, "?kind=simulator") == ["sim"]
    assert hostnames(analyst, "?status=revoked") == ["real"]


def test_online_means_heard_from_within_180_seconds(analyst: Person, db: Session) -> None:
    now = datetime.now(UTC)
    add_device(db, hostname="never")
    add_device(db, hostname="late", last_seen_at=now - timedelta(seconds=185))
    add_device(db, hostname="recent", last_seen_at=now - timedelta(seconds=170))
    items = analyst.client.get(f"{API}/devices").json()["items"]
    assert {i["hostname"]: i["online"] for i in items} == {
        "never": False, "late": False, "recent": True,
    }  # fmt: skip


def test_device_risk_is_its_highest_alert_that_is_not_closed(analyst: Person, db: Session) -> None:
    device = add_device(db)
    url = f"{API}/devices/{device.id}"
    assert analyst.client.get(url).json()["risk_score"] == 0
    raise_or_update_alert(db, add_finding(db, device, entity="a"), risk_of(32.0))
    top = raise_or_update_alert(db, add_finding(db, device, entity="b"), risk_of(57.0))
    db.commit()
    body = analyst.client.get(url).json()
    assert (body["risk_score"], body["risk_level"]) == (57.0, "HIGH")
    closing = {"status": "closed", "verdict": "false_positive"}
    assert analyst.client.patch(f"{API}/alerts/{top.id}", json=closing).status_code == 200
    body = analyst.client.get(url).json()
    assert (body["risk_score"], body["risk_level"]) == (32.0, "MEDIUM")


def test_analyst_updates_context_and_it_is_audited(analyst: Person, db: Session) -> None:
    device = add_device(db)
    change = {
        "criticality": "high",
        "exposure": "internet",
        "confirmed_controls": ["mfa", "lockout_policy"],
    }
    response = analyst.client.patch(f"{API}/devices/{device.id}", json=change)
    body = response.json()
    assert (body["criticality"], body["exposure"]) == ("high", "internet")
    assert body["confirmed_controls"] == ["lockout_policy", "mfa"]
    [row] = audit_rows(db, "device.update")
    assert row.actor_id == str(analyst.id)
    assert row.detail["criticality"] == {"from": "medium", "to": "high"}
    assert row.detail["confirmed_controls"] == {"from": [], "to": ["lockout_policy", "mfa"]}

    # Sending the same values again changes and records nothing.
    assert analyst.client.patch(f"{API}/devices/{device.id}", json=change).status_code == 200
    assert len(audit_rows(db, "device.update")) == 1


def test_only_an_administrator_changes_the_owner(
    analyst: Person, administrator: Person, user: Person, db: Session
) -> None:
    device = add_device(db)
    url = f"{API}/devices/{device.id}"
    body = {"owner_user_id": str(user.id)}
    # The whole request is refused, not just the owner.
    response = analyst.client.patch(url, json={**body, "criticality": "low"})
    assert_error(response, 403, "forbidden")
    assert analyst.client.get(url).json()["criticality"] == "medium"

    assert administrator.client.patch(url, json=body).json()["owner"] == {
        "id": str(user.id),
        "email": user.user.email,
    }
    assert user.client.get(url).status_code == 200
    response = administrator.client.patch(url, json={"owner_user_id": str(uuid4())})
    assert_error(response, 422, "unknown_owner")
    cleared = administrator.client.patch(url, json={"owner_user_id": None})
    assert cleared.json()["owner"] is None
    assert user.client.get(url).status_code == 404


def test_user_role_cannot_change_devices(user: Person, analyst: Person, db: Session) -> None:
    device = add_device(db, owner_id=user.id)
    url = f"{API}/devices/{device.id}"
    assert_error(user.client.patch(url, json={"criticality": "low"}), 403, "forbidden")
    for person in (user, analyst):
        assert_error(person.client.post(f"{url}/revoke"), 403, "forbidden")
        response = person.client.post(f"{API}/devices/enrolment-tokens", json={"kind": "endpoint"})
        assert_error(response, 403, "forbidden")


def active(*collectors: tuple[str, str]) -> set[str]:
    health: dict[str, Any] = {"collectors": [{"name": n, "health": h} for n, h in collectors]}
    return {c.rule.rule_id for c in rule_coverage(health) if c.state is RuleState.ACTIVE}


def test_rule_coverage() -> None:
    every = {rule.rule_id for rule in RULES}
    assert len(every) == 12
    assert active(("replay", "ok")) == every
    assert active(("Security", "ok"), ("System", "ok"), ("Defender", "gap")) == every
    assert active(("Security", "access_denied"), ("System", "ok")) == {"TL-SVC-001", "TL-LOG-001"}
    # A stock client lacks audit policy for some events but still logs failed logons.
    needs_policy = {"TL-ACCT-002", "TL-TASK-001", "TL-PROC-001", "TL-PS-001"}
    stock = active(("Security", "audit_disabled"), ("System", "ok"), ("Defender", "ok"))
    assert stock == every - needs_policy
    assert active(("Microsoft-Windows-Windows Defender/Operational", "ok")) == {"TL-DEF-001"}
    assert active(("psutil_net", "ok")) == set()


def test_blind_rules_give_a_reason(analyst: Person, db: Session) -> None:
    device = add_device(db)
    rules = analyst.client.get(f"{API}/devices/{device.id}").json()["rules"]
    assert len(rules) == 12
    assert {(rule["state"], rule["reason"]) for rule in rules} == {
        ("blind", "No heartbeat received yet")
    }
