import json
from collections.abc import Iterator

import pytest
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.contracts.enums import RiskLevel, RiskSubject
from app.contracts.pipeline import AuditTarget
from app.core.audit import SUCCESS, SYSTEM_ACTOR, write_audit
from app.core.logging import configure_logging
from app.core.models import AuditLog
from app.main import app
from app.modules.alerts.risk_history import record_risk_score
from tests.core.support import API, Person, add_device, assert_error, audit_rows

TARGET = AuditTarget(type="test", id=None)


def test_write_audit_never_commits(db: Session) -> None:
    write_audit(db, SYSTEM_ACTOR, "test.action", TARGET, SUCCESS, {"a": 1})
    assert db.scalars(select(AuditLog)).one().detail == {"a": 1}
    db.rollback()
    assert db.scalars(select(AuditLog)).all() == []


@pytest.mark.parametrize("table", ["audit_log", "risk_scores"])
@pytest.mark.parametrize(
    "statement", ["UPDATE {} SET id = DEFAULT", "DELETE FROM {}", "TRUNCATE {}"]
)
def test_the_app_role_cannot_change_history(db: Session, table: str, statement: str) -> None:
    device = add_device(db)
    record_risk_score(db, RiskSubject.DEVICE, device.id, 10.0, RiskLevel.LOW, {})
    write_audit(db, SYSTEM_ACTOR, "test.action", TARGET, SUCCESS, {})
    db.commit()
    assert db.scalar(text("SELECT current_user")) == "tl_app"
    with pytest.raises(ProgrammingError, match=f"permission denied for table {table}"):
        db.execute(text(statement.format(table)))


def test_a_denied_request_is_audited_although_it_rolls_back(user: Person, db: Session) -> None:
    response = user.client.get(f"{API}/audit-log")
    body = assert_error(response, 403, "forbidden")
    [row] = audit_rows(db, "access.denied")
    assert (row.actor_type, row.actor_id, row.outcome) == ("user", str(user.id), "denied")
    assert row.target_id == f"GET {API}/audit-log"
    assert str(row.request_id) == body["request_id"]


@pytest.fixture
def json_logs() -> Iterator[None]:
    yield
    structlog.reset_defaults()


@pytest.mark.usefixtures("json_logs")
def test_logs_are_one_json_object_per_line(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO")
    client = TestClient(app, base_url="https://testserver")
    response = client.get(f"{API}/nope%0A{{%22level%22:%22forged%22}}?token=hunter2")
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    [entry] = [line for line in lines if line["event"] == "request"]
    assert entry["path"].startswith(f"{API}/nope\n")
    assert entry["status"] == 404
    assert entry["request_id"] == response.headers["x-request-id"]
    # The test client logs the URL it calls. The server must not.
    server_lines = [line for line in lines if line["logger"] != "httpx2"]
    assert "hunter2" not in json.dumps(server_lines)
