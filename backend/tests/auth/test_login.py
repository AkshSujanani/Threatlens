from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.contracts.enums import Role
from app.core.config import get_settings
from app.core.rate_limit import reset_rate_limits
from app.core.security import SESSION_COOKIE, create_session_token
from app.modules.auth.models import User, UserSession
from tests.core.support import (
    API,
    PASSWORD,
    Person,
    add_credential,
    add_device,
    add_user,
    assert_error,
    audit_rows,
    new_client,
    sign_in,
)

WRONG = "not the right passphrase"


def attempt(client: TestClient, email: str, password: str) -> Any:
    reset_rate_limits()  # these tests are about the account lock, not the address limit
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def test_login_sets_the_agreed_cookie_and_hides_the_token(
    anonymous: TestClient, db: Session
) -> None:
    user = add_user(db, Role.ANALYST, "Person@Example.com")
    response = attempt(anonymous, " person@example.COM ", PASSWORD)
    assert response.json() == {"id": str(user.id), "email": "Person@Example.com", "role": "analyst"}

    [header] = response.headers.get_list("set-cookie")
    pair, *attributes = header.split("; ")
    name, token = pair.split("=", 1)
    assert name == "__Host-Http-tl_session"
    assert {a.lower() for a in attributes} == {
        "path=/", "max-age=28800", "secure", "httponly", "samesite=strict",
    }  # fmt: skip
    assert token not in response.text

    claims = jwt.decode(token, options={"verify_signature": False})
    session = db.scalars(select(UserSession)).one()
    assert set(claims) == {"iss", "aud", "sub", "sid", "iat", "exp"}
    assert (claims["iss"], claims["aud"]) == ("threatlens", "threatlens-web")
    assert (claims["sub"], claims["sid"]) == (str(user.id), str(session.id))
    assert claims["exp"] - claims["iat"] == 8 * 3600
    assert [row.outcome for row in audit_rows(db, "auth.login")] == ["success"]


def test_each_login_is_a_new_session(db: Session, analyst: Person) -> None:
    first = analyst.client.cookies[SESSION_COOKIE]
    assert attempt(analyst.client, analyst.user.email, PASSWORD).status_code == 200
    assert analyst.client.cookies[SESSION_COOKIE] != first
    assert len(db.scalars(select(UserSession)).all()) == 2


def test_every_failure_looks_the_same(anonymous: TestClient, db: Session) -> None:
    active = add_user(db, Role.USER)
    inactive = add_user(db, Role.USER)
    inactive.is_active = False
    locked = add_user(db, Role.USER)
    locked.locked_until = datetime.now(UTC) + timedelta(minutes=5)
    db.commit()
    bodies = []
    for email, password in [
        ("nobody@example.com", PASSWORD),
        (active.email, WRONG),
        (inactive.email, PASSWORD),
        (locked.email, PASSWORD),
    ]:
        response = attempt(anonymous, email, password)
        assert "set-cookie" not in response.headers
        body = assert_error(response, 401, "invalid_login")
        del body["request_id"]
        bodies.append(body)
    assert all(body == bodies[0] for body in bodies)

    # Only the audit log knows the difference. It never holds what was typed.
    rows = audit_rows(db, "auth.login")
    assert [row.detail["reason"] for row in rows] == [
        "unknown_user", "wrong_password", "inactive", "locked",
    ]  # fmt: skip
    assert rows[0].target_id is None
    assert "nobody@example.com" not in str([(row.actor_id, row.detail) for row in rows])


def test_account_locks_for_15_minutes_after_10_failures(anonymous: TestClient, db: Session) -> None:
    user = add_user(db, Role.USER)
    for _ in range(9):
        attempt(anonymous, user.email, WRONG)
    db.refresh(user)
    assert (user.failed_logins, user.locked_until) == (9, None)
    attempt(anonymous, user.email, WRONG)
    db.refresh(user)
    assert user.locked_until is not None
    remaining = user.locked_until - datetime.now(UTC)
    assert timedelta(minutes=14) < remaining <= timedelta(minutes=15)

    locked_until = user.locked_until
    assert_error(attempt(anonymous, user.email, PASSWORD), 401, "invalid_login")
    attempt(anonymous, user.email, WRONG)
    db.refresh(user)
    assert user.locked_until == locked_until  # an attacker cannot extend the lock

    user.locked_until = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert attempt(anonymous, user.email, PASSWORD).status_code == 200
    db.refresh(user)
    assert user.failed_logins == 0
    assert user.locked_until is None


def test_success_resets_the_failure_count(anonymous: TestClient, db: Session) -> None:
    user = add_user(db, Role.USER)
    attempt(anonymous, user.email, WRONG)
    attempt(anonymous, user.email, PASSWORD)
    db.refresh(user)
    assert user.failed_logins == 0


def test_login_is_limited_to_10_a_minute_per_address(anonymous: TestClient) -> None:
    body = {"email": "nobody@example.com", "password": WRONG}
    statuses = [anonymous.post(f"{API}/auth/login", json=body).status_code for _ in range(11)]
    assert statuses == [401] * 10 + [429]


@pytest.mark.parametrize("text_value", ["a\x00@example.com", "a\ud800@example.com"])
def test_unstorable_text_is_a_422(anonymous: TestClient, text_value: str) -> None:
    escaped = text_value.encode("unicode_escape").decode().replace("\\x00", "\\u0000")
    response = anonymous.post(
        f"{API}/auth/login",
        content=f'{{"email": "{escaped}", "password": "x"}}',
        headers={"Content-Type": "application/json"},
    )
    assert_error(response, 422, "validation_error")


def test_logout_kills_the_old_cookie(db: Session, analyst: Person) -> None:
    old = analyst.client.cookies[SESSION_COOKIE]
    response = analyst.client.post(f"{API}/auth/logout")
    assert response.status_code == 204
    header = response.headers["set-cookie"].lower()
    assert header.startswith('__host-http-tl_session="";')
    for attribute in ("max-age=0", "path=/", "secure", "httponly", "samesite=strict"):
        assert attribute in header.split("; ")
    assert SESSION_COOKIE not in analyst.client.cookies

    replay = new_client()
    replay.cookies.set(SESSION_COOKIE, old)
    assert_error(replay.get(f"{API}/auth/me"), 401, "not_authenticated")
    assert db.scalars(select(UserSession)).one().revoked_at is not None
    [row] = audit_rows(db, "auth.logout")
    assert row.actor_id == str(analyst.id)


def test_role_comes_from_the_database(db: Session, administrator: Person) -> None:
    client = administrator.client
    assert client.get(f"{API}/audit-log").status_code == 200
    db.execute(text("UPDATE users SET role = 'user'"))
    db.commit()
    assert_error(client.get(f"{API}/audit-log"), 403, "forbidden")
    assert client.get(f"{API}/auth/me").json()["role"] == "user"


def me_with(token: str) -> Any:
    client = new_client()
    client.cookies.set(SESSION_COOKIE, token)
    return client.get(f"{API}/auth/me")


def test_tampered_tokens_are_refused(db: Session, analyst: Person) -> None:
    good = analyst.client.cookies[SESSION_COOKIE]
    claims = jwt.decode(good, options={"verify_signature": False})
    secret = get_settings().jwt_secret.get_secret_value()

    def signed(**changes: Any) -> str:
        merged = {**claims, **changes}
        return jwt.encode({k: v for k, v in merged.items() if v is not None}, secret, "HS256")

    assert me_with(signed()).status_code == 200
    bad = [
        "",
        "garbage",
        jwt.encode(claims, None, "none"),
        jwt.encode(claims, "x" * 32, "HS256"),
        jwt.encode(claims, secret * 2, "HS512"),
        signed(aud="other"),
        signed(iss="other"),
        signed(exp=claims["iat"] - 1),
        signed(exp=None),
        signed(sid=None),
        signed(sid="not-a-uuid"),
        signed(sid=7),
        signed(sid=str(uuid4())),
    ]
    for token in bad:
        assert_error(me_with(token), 401, "not_authenticated")


def test_a_session_works_only_for_its_own_user_and_until_it_expires(
    db: Session, analyst: Person
) -> None:
    other = add_user(db, Role.ADMINISTRATOR)
    session = db.scalars(select(UserSession)).one()
    now = datetime.now(UTC)
    assert me_with(create_session_token(other.id, session.id, now)).status_code == 401
    session.expires_at = now - timedelta(seconds=1)
    db.commit()
    assert me_with(create_session_token(analyst.id, session.id, now)).status_code == 401


def test_users_and_agents_cannot_use_each_others_routes(db: Session) -> None:
    person = sign_in(db, Role.ADMINISTRATOR)
    credential = add_credential(db, add_device(db))
    token = person.client.cookies[SESSION_COOKIE]

    client = new_client()
    for bearer in (credential, token):
        response = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {bearer}"})
        assert_error(response, 401, "not_authenticated")
    for path in ("heartbeat", "events"):
        assert_error(person.client.post(f"{API}/agent/{path}", json={}), 401, "invalid_credential")
        response = client.post(
            f"{API}/agent/{path}", json={}, headers={"Authorization": f"Bearer {token}"}
        )
        assert_error(response, 401, "invalid_credential")


def test_outdated_hash_is_replaced_at_login(
    anonymous: TestClient, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = add_user(db, Role.USER)
    monkeypatch.setattr(
        "app.modules.auth.service.verify_password", lambda _password, _stored: (True, "new hash")
    )
    assert attempt(anonymous, user.email, PASSWORD).status_code == 200
    db.rollback()
    assert db.scalars(select(User.password_hash)).one() == "new hash"
