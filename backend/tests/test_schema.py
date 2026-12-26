"""Migration, constraints and grants on a real PostgreSQL server.

Uses its own temporary database on the server named by DATABASE_URL, so parallel runs do not
disturb each other. The role in DATABASE_URL must be able to create databases and roles.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, inspect, make_url, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.contracts.enums import (
    AlertStatus,
    DeviceKind,
    MlStatus,
    RiskLevel,
    Severity,
    Verdict,
)
from app.core.db import database_url
from app.models import Alert, AuditLog, Base, Device

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def engine() -> Iterator[Engine]:
    server = create_engine(database_url(), isolation_level="AUTOCOMMIT")
    name = f"tl_tmp_{uuid4().hex}"
    with server.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))
    url = make_url(database_url()).set(database=name)
    engine = create_engine(url)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
            config = Config(BACKEND / "alembic.ini")
            command.upgrade(config, "head")
            command.downgrade(config, "base")
            assert inspect(engine).get_table_names() == ["alembic_version"]
            command.upgrade(config, "head")
            command.check(config)  # the models and the migration describe the same schema
        yield engine
    finally:
        engine.dispose()
        with server.connect() as connection:
            connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        server.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    with Session(engine) as session:
        yield session  # never committed


def make_device(db: Session) -> Device:
    device = Device(
        hostname="SIM-WIN-01",
        kind=DeviceKind.SIMULATOR,
        os_version="11",
        agent_version="0.1.0",
        consent_version="1",
        consented_at=datetime.now(UTC),
    )
    db.add(device)
    db.flush()
    return device


def make_alert(device: Device, group_key: str = "TL-LOG-001:d:-") -> Alert:
    now = datetime.now(UTC)
    return Alert(
        device_id=device.id,
        group_key=group_key,
        rule_id="TL-LOG-001",
        title="Audit log cleared",
        severity=Severity.HIGH,
        risk_score=57.0,
        risk_level=RiskLevel.HIGH,
        ml_status=MlStatus.PENDING,
        first_seen=now,
        last_seen=now,
    )


def test_tables(engine: Engine) -> None:
    tables = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)
    assert not tables & {"entities", "edges"}


def test_values_round_trip_as_python_types(db: Session) -> None:
    device = make_device(db)
    alert = make_alert(device)
    entry = AuditLog(
        actor_type="system", action="test", target_type="x", outcome="success", detail={"a": 1}
    )
    entry.ip = ip_address("192.0.2.1")
    db.add_all([alert, entry])
    db.flush()
    db.expire_all()
    assert device.kind is DeviceKind.SIMULATOR
    assert device.criticality == "medium"
    assert device.exposure == "internal"
    assert device.confirmed_controls == []
    assert (alert.risk_score, type(alert.risk_score)) == (57.0, float)
    assert alert.status is AlertStatus.OPEN
    assert entry.ip == ip_address("192.0.2.1")


def test_one_alert_per_group_key_until_it_is_closed(db: Session) -> None:
    device = make_device(db)
    first = make_alert(device)
    db.add(first)
    db.flush()
    with pytest.raises(IntegrityError, match="uq_alerts_group_key_not_closed"), db.begin_nested():
        db.add(make_alert(device))
        db.flush()

    first.status = AlertStatus.CLOSED
    first.verdict = Verdict.BENIGN_EXPECTED
    first.closed_at = datetime.now(UTC)
    db.flush()
    db.add(make_alert(device))
    db.flush()


def test_closed_alert_needs_a_verdict(db: Session) -> None:
    alert = make_alert(make_device(db))
    alert.status = AlertStatus.CLOSED
    db.add(alert)
    with pytest.raises(IntegrityError, match="ck_alerts_closed"):
        db.flush()


def add_audit_row(db: Session) -> None:
    db.add(AuditLog(actor_type="system", action="t", target_type="x", outcome="success", detail={}))
    db.flush()


CHANGES = [
    "UPDATE audit_log SET action = 'forged'",
    "DELETE FROM audit_log",
    "TRUNCATE audit_log",
]


@pytest.mark.parametrize("statement", CHANGES)
def test_tl_app_can_add_but_not_change_audit_rows(db: Session, statement: str) -> None:
    db.execute(text("SET LOCAL ROLE tl_app"))
    add_audit_row(db)
    assert db.scalars(select(AuditLog)).one().action == "t"
    with pytest.raises(ProgrammingError, match="permission denied for table audit_log"):
        db.execute(text(statement))


@pytest.mark.parametrize("statement", CHANGES)
def test_trigger_blocks_the_table_owner_too(db: Session, statement: str) -> None:
    add_audit_row(db)
    with pytest.raises(ProgrammingError, match="audit_log is append-only"):
        db.execute(text(statement))


def test_tl_app_privileges(engine: Engine) -> None:
    query = text("SELECT has_table_privilege('tl_app', :table, :privilege)")
    insert_only = {"audit_log", "risk_scores"}
    with engine.connect() as connection:
        for table in Base.metadata.tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                expected = privilege in {"SELECT", "INSERT"} or (
                    privilege in {"UPDATE", "DELETE"} and table not in insert_only
                )
                allowed = connection.scalar(query, {"table": table, "privilege": privilege})
                assert allowed is expected, (table, privilege)
