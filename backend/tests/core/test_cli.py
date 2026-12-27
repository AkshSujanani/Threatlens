import io
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.contracts.enums import Role
from app.modules.alerts.service import raise_or_update_alert
from app.modules.auth.models import User
from app.modules.events.models import StoredEvent
from app.modules.incidents.service import promote_if_needed
from tests.core.support import (
    API,
    NOW,
    PASSWORD,
    Person,
    add_device,
    add_events,
    add_finding,
    add_user,
    audit_rows,
    new_client,
    risk_of,
)


def run(monkeypatch: pytest.MonkeyPatch, *argv: str, stdin: str = "") -> int:
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return cli.main(argv)


def create(monkeypatch: pytest.MonkeyPatch, email: str, password: str) -> int:
    argv = ("create-user", "--email", email, "--role", "administrator", "--password-stdin")
    return run(monkeypatch, *argv, stdin=password + "\n")


def test_created_user_can_log_in(
    monkeypatch: pytest.MonkeyPatch, db: Session, capsys: pytest.CaptureFixture[str]
) -> None:
    assert create(monkeypatch, "Admin@Example.com", PASSWORD) == 0
    login = {"email": "admin@example.com", "password": PASSWORD}
    response = new_client().post(f"{API}/auth/login", json=login)
    assert response.json()["role"] == "administrator"
    [row] = audit_rows(db, "user.create")
    assert (row.actor_type, row.detail) == ("cli", {"role": "administrator"})
    assert PASSWORD not in capsys.readouterr().out

    assert create(monkeypatch, "ADMIN@example.com", PASSWORD) == 1
    assert "already exists" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("email", "password"),
    [("a@example.com", "short"), ("a@example.com", "passwordpassword"), ("nope", PASSWORD)],
)
def test_bad_account_is_not_created(
    monkeypatch: pytest.MonkeyPatch, db: Session, email: str, password: str
) -> None:
    assert create(monkeypatch, email, password) == 1
    assert db.scalars(select(User)).all() == []


@pytest.mark.parametrize(
    "argv", [("set-role", "--role", "analyst", "--email"), ("disable-user", "--email")]
)
def test_the_last_active_administrator_stays(
    monkeypatch: pytest.MonkeyPatch,
    db: Session,
    capsys: pytest.CaptureFixture[str],
    argv: tuple[str, ...],
) -> None:
    first = add_user(db, Role.ADMINISTRATOR)
    second = add_user(db, Role.ADMINISTRATOR)
    assert run(monkeypatch, "disable-user", "--email", second.email) == 0
    # A disabled administrator does not count.
    assert run(monkeypatch, *argv, first.email) == 1
    assert "last active administrator" in capsys.readouterr().err
    assert run(monkeypatch, "enable-user", "--email", second.email) == 0
    assert run(monkeypatch, *argv, first.email) == 0


def test_role_change_applies_to_a_live_session(
    monkeypatch: pytest.MonkeyPatch, db: Session, administrator: Person
) -> None:
    add_user(db, Role.ADMINISTRATOR)
    client = administrator.client
    assert client.get(f"{API}/audit-log").status_code == 200
    assert run(monkeypatch, "set-role", "--role", "user", "--email", administrator.user.email) == 0
    assert client.get(f"{API}/audit-log").status_code == 403
    assert client.get(f"{API}/auth/me").json()["role"] == "user"
    [row] = audit_rows(db, "user.set_role")
    assert row.detail == {"from": "administrator", "to": "user"}


def test_disabling_ends_the_session(
    monkeypatch: pytest.MonkeyPatch, db: Session, analyst: Person
) -> None:
    email = analyst.user.email
    assert run(monkeypatch, "disable-user", "--email", email) == 0
    assert analyst.client.get(f"{API}/auth/me").status_code == 401
    # Enabling the account again does not bring the old session back.
    assert run(monkeypatch, "enable-user", "--email", email) == 0
    assert analyst.client.get(f"{API}/auth/me").status_code == 401


def test_retention_keeps_recent_events_and_incident_evidence(
    monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    device = add_device(db)
    old = NOW - timedelta(days=31)
    in_incident = add_finding(db, device, entity="kept", events=2)
    alert_only = add_finding(db, device, entity="dropped", events=2)
    alert = raise_or_update_alert(db, in_incident, risk_of(57.0))
    assert promote_if_needed(db, alert) is not None
    raise_or_update_alert(db, alert_only, risk_of(20.0))
    for event in db.scalars(select(StoredEvent)):
        event.received_at = old
    kept = {event.id for event in db.scalars(select(StoredEvent).order_by(StoredEvent.id).limit(2))}
    add_events(db, device, 3, received_at=old)
    # A replayed event is old in event time but has just arrived.
    kept |= {event.id for event in add_events(db, device, 1, at=old)}
    db.commit()

    monkeypatch.setattr(cli, "DELETE_CHUNK", 2)
    assert run(monkeypatch, "retention-cleanup") == 0
    assert set(db.scalars(select(StoredEvent.id))) == kept
    assert audit_rows(db, "retention.cleanup")[0].detail["deleted"] == 5


def test_ids_are_never_emails_in_the_audit_log(
    monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    create(monkeypatch, "admin@example.com", PASSWORD)
    for row in audit_rows(db, "user.create"):
        assert row.target_id is not None
        UUID(row.target_id)
