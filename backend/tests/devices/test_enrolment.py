from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import security
from app.core.rate_limit import reset_rate_limits
from app.core.security import hash_token, parse_credential
from app.main import app
from app.modules.devices.models import AgentCredential, Device, EnrolmentToken
from tests.core.support import (
    API,
    Person,
    add_credential,
    add_device,
    assert_error,
    audit_rows,
)

HOST = {"hostname": "PC-1", "os_version": "11", "agent_version": "0.1.0", "consent_version": "1"}
HEARTBEAT = {
    "agent_version": "0.2.0",
    "sent_at": "2026-12-26T10:00:00Z",
    "utc_offset_minutes": 330,
    "queue_depth": 3,
    "oldest_queued_seconds": 4,
    "dropped_count": 0,
    "rejected_count": 1,
    "command_line_mode": "none",
    "collectors": [{"name": "Security", "health": "ok"}],
}


def agent_client() -> TestClient:
    """Agents send neither cookies nor CSRF headers."""
    return TestClient(app, base_url="https://testserver")


def new_token(administrator: Person, kind: str = "endpoint") -> str:
    response = administrator.client.post(f"{API}/devices/enrolment-tokens", json={"kind": kind})
    assert response.status_code == 201, response.text
    token: str = response.json()["token"]
    return token


def enrol(token: str) -> Any:
    return agent_client().post(f"{API}/agent/enrol", json={"token": token, **HOST})


def heartbeat(credential: str) -> Any:
    headers = {"Authorization": f"Bearer {credential}"}
    return agent_client().post(f"{API}/agent/heartbeat", json=HEARTBEAT, headers=headers)


def test_token_is_shown_once_and_stored_hashed(administrator: Person, db: Session) -> None:
    response = administrator.client.post(
        f"{API}/devices/enrolment-tokens", json={"kind": "simulator"}
    )
    body = response.json()
    assert body["token"].startswith("tle_")
    assert len(body["token"]) == 47
    row = db.scalars(select(EnrolmentToken)).one()
    assert row.token_hash == hash_token(body["token"])
    assert row.expires_at - row.created_at == timedelta(minutes=15)
    [entry] = audit_rows(db, "device.create_enrolment_token")
    assert body["token"] not in str(entry.detail)


def test_enrolment_creates_a_working_device(administrator: Person, db: Session) -> None:
    response = enrol(new_token(administrator, "simulator"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["kind"] == "simulator"

    device = db.scalars(select(Device)).one()
    assert str(device.id) == body["device_id"]
    assert (device.hostname, device.platform, device.consent_version) == ("PC-1", "windows", "1")
    parsed = parse_credential(body["credential"])
    assert parsed is not None
    stored = db.scalars(select(AgentCredential)).one()
    assert (stored.id, stored.secret_hash) == (parsed[0], hash_token(parsed[1]))
    assert db.scalars(select(EnrolmentToken.device_id)).one() == device.id
    [entry] = audit_rows(db, "device.enrol")
    assert (entry.actor_type, entry.target_id) == ("agent", str(device.id))
    assert parsed[1] not in str(entry.detail)

    assert heartbeat(body["credential"]).status_code == 204
    db.expire_all()
    assert device.agent_version == "0.2.0"
    assert device.utc_offset_minutes == 330
    assert device.last_seen_at is not None
    assert device.agent_health is not None
    assert device.agent_health["queue_depth"] == 3
    assert device.agent_health["collectors"] == [{"name": "Security", "health": "ok"}]


def test_every_enrolment_failure_is_the_same_401(administrator: Person, db: Session) -> None:
    used, expired = new_token(administrator), new_token(administrator)
    assert enrol(used).status_code == 200
    row = db.scalars(
        select(EnrolmentToken).where(EnrolmentToken.token_hash == hash_token(expired))
    ).one()
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    bodies = []
    for token in (used, expired, "tle_unknown", "nonsense"):
        body = assert_error(enrol(token), 401, "enrolment_failed")
        del body["request_id"]
        bodies.append(body)
    assert all(body == bodies[0] for body in bodies)
    assert db.scalar(select(func.count()).select_from(Device)) == 1
    outcomes = Counter(row.outcome for row in audit_rows(db, "device.enrol"))
    assert outcomes == {"success": 1, "failure": 4}


@pytest.mark.parametrize("_attempt", range(5))
def test_parallel_enrolment_has_exactly_one_winner(
    _attempt: int, administrator: Person, db: Session
) -> None:
    token = new_token(administrator)
    barrier = Barrier(4)

    def race(_index: int) -> int:
        barrier.wait()
        status: int = enrol(token).status_code
        return status

    with ThreadPoolExecutor(4) as pool:
        statuses = sorted(pool.map(race, range(4)))
    assert statuses == [200, 401, 401, 401]
    assert db.scalar(select(func.count()).select_from(Device)) == 1
    assert db.scalar(select(func.count()).select_from(AgentCredential)) == 1


def test_enrolment_is_limited_to_5_a_minute_per_address() -> None:
    assert [enrol("tle_x").status_code for _ in range(6)] == [401] * 5 + [429]


def test_nul_in_a_hostname_is_a_422(administrator: Person) -> None:
    body = {"token": new_token(administrator), **HOST, "hostname": "a\x00b"}
    response = agent_client().post(f"{API}/agent/enrol", json=body)
    assert_error(response, 422, "validation_error")


@pytest.mark.parametrize("secret", ["a_b_c", "_leading", "trailing_", "__", "tld_x_y"])
def test_underscores_in_the_secret_survive_parsing(secret: str) -> None:
    credential_id = uuid4()
    assert parse_credential(f"tld_{credential_id}_{secret}") == (credential_id, secret)


@pytest.mark.parametrize(
    "credential", ["", "tld", "tld__x", "tld_no-uuid_x", f"tle_{uuid4()}_x", f"tld_{uuid4()}_"]
)
def test_malformed_credentials_do_not_parse(credential: str) -> None:
    assert parse_credential(credential) is None


def test_credential_with_underscores_works_end_to_end(
    administrator: Person, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "ab_cd__ef_" + "g" * 33
    make: Callable[[], str] = lambda: secret  # noqa: E731
    monkeypatch.setattr("app.modules.devices.service.new_credential_secret", make)
    credential = enrol(new_token(administrator)).json()["credential"]
    assert credential.endswith(f"_{secret}")
    assert heartbeat(credential).status_code == 204
    assert_error(heartbeat(credential[:-1]), 401, "invalid_credential")
    assert_error(heartbeat(credential + "g"), 401, "invalid_credential")


def test_revocation_applies_to_the_next_request(administrator: Person, db: Session) -> None:
    device = add_device(db)
    credential = add_credential(db, device)
    other = add_credential(db, add_device(db, hostname="other"))
    assert heartbeat(credential).status_code == 204

    url = f"{API}/devices/{device.id}/revoke"
    assert administrator.client.post(url).json()["status"] == "revoked"
    assert_error(heartbeat(credential), 401, "invalid_credential")
    assert heartbeat(other).status_code == 204

    assert administrator.client.post(url).status_code == 200  # repeating it is harmless
    assert len(audit_rows(db, "device.revoke")) == 1


def test_a_credential_cannot_be_used_with_another_id(db: Session) -> None:
    first = add_credential(db, add_device(db))
    second = add_credential(db, add_device(db))
    parsed = parse_credential(second)
    assert parsed is not None
    mixed = f"{first[: 4 + len(str(UUID(int=0)))]}_{parsed[1]}"
    assert_error(heartbeat(mixed), 401, "invalid_credential")


def test_agent_limit_is_120_a_minute_per_credential(db: Session) -> None:
    device = add_device(db)
    credential, other = add_credential(db, device), add_credential(db, device)
    reset_rate_limits()
    statuses = Counter(heartbeat(credential).status_code for _ in range(121))
    assert statuses == {204: 120, 429: 1}
    assert int(heartbeat(credential).headers["retry-after"]) >= 1
    assert heartbeat(other).status_code == 204


def test_last_used_is_written_at_most_once_a_minute(db: Session) -> None:
    credential = add_credential(db, add_device(db))
    heartbeat(credential)
    first = db.scalars(select(AgentCredential.last_used_at)).one()
    assert first is not None
    heartbeat(credential)
    db.rollback()
    assert db.scalars(select(AgentCredential.last_used_at)).one() == first


def test_secrets_have_256_bits() -> None:
    assert len(security.new_credential_secret()) == 43
    assert len({security.new_enrolment_token() for _ in range(50)}) == 50
