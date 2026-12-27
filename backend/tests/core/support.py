"""Fixtures and builders for the platform tests. Each test package imports them in conftest.py.

Tests run the real app on a temporary PostgreSQL database, connected as `tl_app`, so a missing
grant fails a test. `admin_db` connects as the owner. Every table is emptied before each test.
"""

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, make_url, select, text
from sqlalchemy.orm import Session

from app.contracts.enums import (
    BatchStatus,
    Criticality,
    DeviceKind,
    Exposure,
    FindingSource,
    MlStatus,
    Outcome,
    RiskLevel,
    Role,
    Severity,
)
from app.contracts.events import Category
from app.contracts.pipeline import (
    RISK_VERSION,
    RiskBreakdown,
    RiskInput,
    RiskResult,
    make_dedup_key,
)
from app.core.config import get_settings
from app.core.csrf import CSRF_HEADER
from app.core.db import database_url, get_engine, get_sessionmaker
from app.core.models import AuditLog
from app.core.rate_limit import reset_rate_limits
from app.core.security import format_credential, hash_password, hash_token, new_credential_secret
from app.main import app
from app.models import Base
from app.modules.auth.models import User
from app.modules.detection.models import Finding, FindingEvent
from app.modules.devices.models import AgentCredential, Device
from app.modules.events.models import StoredEvent
from app.modules.ingest.models import IngestBatch

BACKEND = Path(__file__).resolve().parents[2]
ORIGIN = "https://threatlens.test"
CSRF_HEADERS = {CSRF_HEADER: "1", "Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
PASSWORD = "a long enough passphrase"  # noqa: S105 - test data
NOW = datetime.now(UTC)
API = "/api/v1"


@pytest.fixture(scope="package")
def owner_engine() -> Iterator[Engine]:
    """A migrated temporary database. It also points the app at that database, as `tl_app`."""
    server = create_engine(database_url(), isolation_level="AUTOCOMMIT")
    name = f"tl_tmp_{uuid4().hex}"
    with server.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))
    owner_url = make_url(database_url()).set(database=name)
    engine = create_engine(owner_url)
    with pytest.MonkeyPatch.context() as patch:
        try:
            patch.setenv("DATABASE_URL", owner_url.render_as_string(hide_password=False))
            command.upgrade(Config(BACKEND / "alembic.ini"), "head")
            app_url = owner_url.update_query_dict({"options": "-c role=tl_app"})
            patch.setenv("DATABASE_URL", app_url.render_as_string(hide_password=False))
            patch.setenv("JWT_SECRET", secrets.token_hex(32))
            patch.setenv("ALLOWED_ORIGINS", ORIGIN)
            _forget_settings()
            yield engine
        finally:
            _forget_settings()
            engine.dispose()
            with server.connect() as connection:
                connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
            server.dispose()


def _forget_settings() -> None:
    if get_engine.cache_info().currsize:
        get_engine().dispose()
    for cached in (get_engine, get_sessionmaker, get_settings):
        cached.cache_clear()


@pytest.fixture(autouse=True)
def _clean(owner_engine: Engine) -> None:
    reset_rate_limits()
    with owner_engine.begin() as connection:
        # Switches off the append-only trigger of audit_log for this transaction.
        connection.execute(text("SET LOCAL session_replication_role = replica"))
        tables = ", ".join(Base.metadata.tables)
        connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY"))


@pytest.fixture
def db(owner_engine: Engine) -> Iterator[Session]:
    """A session as `tl_app`, like the API and the worker."""
    with get_sessionmaker()() as session:
        yield session


@pytest.fixture
def admin_db(owner_engine: Engine) -> Iterator[Session]:
    with Session(owner_engine, expire_on_commit=False) as session:
        yield session


@pytest.fixture
def anonymous(owner_engine: Engine) -> TestClient:
    return new_client()


def new_client() -> TestClient:
    """HTTPS, because the cookie is `Secure`. Sends what the web client sends."""
    return TestClient(app, base_url="https://testserver", headers=CSRF_HEADERS)


# Hashing takes over 100 ms, so every test user shares one hash.
_shared_hash: list[str] = []


def add_user(db: Session, role: Role, email: str | None = None) -> User:
    if not _shared_hash:
        _shared_hash.append(hash_password(PASSWORD))
    email = email or f"{role.value}-{uuid4().hex[:8]}@example.com"
    user = User(email=email, password_hash=_shared_hash[0], role=role)
    db.add(user)
    db.commit()
    return user


@dataclass
class Person:
    user: User
    client: TestClient

    @property
    def id(self) -> UUID:
        return self.user.id


def sign_in(db: Session, role: Role) -> Person:
    """Log in through the real endpoint."""
    user = add_user(db, role)
    client = new_client()
    response = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    reset_rate_limits()
    return Person(user, client)


@pytest.fixture
def administrator(db: Session) -> Person:
    return sign_in(db, Role.ADMINISTRATOR)


@pytest.fixture
def analyst(db: Session) -> Person:
    return sign_in(db, Role.ANALYST)


@pytest.fixture
def user(db: Session) -> Person:
    return sign_in(db, Role.USER)


def assert_error(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    assert set(body) == {"detail", "code", "request_id", "errors"}
    assert body["code"] == code
    return body


def audit_rows(db: Session, action: str) -> list[AuditLog]:
    db.rollback()  # see what other connections have committed
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


# Builders for rows that the pipeline would write


def add_device(
    db: Session,
    *,
    hostname: str = "SIM-WIN-01",
    kind: DeviceKind = DeviceKind.SIMULATOR,
    owner_id: UUID | None = None,
    last_seen_at: datetime | None = None,
    agent_health: dict[str, Any] | None = None,
) -> Device:
    device = Device(
        hostname=hostname,
        kind=kind,
        os_version="11",
        agent_version="0.1.0",
        consent_version="1",
        consented_at=NOW,
        owner_user_id=owner_id,
        last_seen_at=last_seen_at,
        agent_health=agent_health,
    )
    db.add(device)
    db.commit()
    return device


def add_credential(db: Session, device: Device) -> str:
    secret = new_credential_secret()
    credential = AgentCredential(device_id=device.id, secret_hash=hash_token(secret))
    db.add(credential)
    db.commit()
    return format_credential(credential.id, secret)


def add_events(
    db: Session, device: Device, count: int, *, at: datetime = NOW, received_at: datetime = NOW
) -> list[StoredEvent]:
    batch = IngestBatch(
        device_id=device.id,
        batch_id=uuid4(),
        schema_version="1.0",
        event_count=count,
        sent_at=received_at,
        received_at=received_at,
        status=BatchStatus.DONE,
    )
    db.add(batch)
    db.flush()
    events = [
        StoredEvent(
            ingest_batch_id=batch.id,
            device_id=device.id,
            event_id=uuid4(),
            schema_version="1.0",
            occurred_at=at + timedelta(seconds=index),
            received_at=received_at,
            category=Category.AUTHENTICATION,
            action="logon",
            outcome=Outcome.FAILURE,
            synthetic=True,
            source_channel="Security",
            source_code="4625",
            target_user_name="secret-target",
            src_ip=ip_address("192.0.2.10"),
            payload={"action": "logon", "target_user": {"name": "secret-target"}},
        )
        for index in range(count)
    ]
    db.add_all(events)
    db.flush()
    return events


def add_finding(
    db: Session,
    device: Device,
    *,
    rule_id: str | None = "TL-AUTH-001",
    entity: str = "alice",
    events: int = 1,
    severity: Severity = Severity.MEDIUM,
    title: str = "Repeated failed logons",
    at: datetime = NOW,
) -> Finding:
    """What `record_finding` will write. Not committed."""
    stored = add_events(db, device, events, at=at)
    finding = Finding(
        device_id=device.id,
        source=FindingSource.RULE if rule_id else FindingSource.ML,
        rule_id=rule_id,
        entity=entity,
        dedup_key=make_dedup_key(rule_id, device.id, entity, str(uuid4())),
        severity=severity,
        confidence=0.8,
        title=title,
        evidence={"target_user": "secret-target"},
        attack_techniques=["T1110.001"],
        first_seen=stored[0].occurred_at,
        last_seen=stored[-1].occurred_at,
        event_count=events,
    )
    db.add(finding)
    db.flush()
    db.add_all(FindingEvent(finding_id=finding.id, event_id=event.id) for event in stored)
    db.flush()
    return finding


def risk_of(
    score: float,
    *,
    rule_id: str | None = "TL-AUTH-001",
    ml_status: MlStatus = MlStatus.PENDING,
) -> RiskResult:
    """A result with a chosen score, so these tests do not depend on the risk formula."""
    level = (
        RiskLevel.LOW
        if score < 25
        else RiskLevel.MEDIUM
        if score < 50
        else RiskLevel.HIGH
        if score < 75
        else RiskLevel.CRITICAL
    )
    rule = score / 0.8
    return RiskResult(
        risk_version=RISK_VERSION,
        score=score,
        level=level,
        breakdown=RiskBreakdown(
            rule=rule, anomaly=0, relationships=0, context=score - rule, mitigation=0
        ),
        inputs=RiskInput(
            rule_id=rule_id,
            severity=Severity.MEDIUM,
            rule_confidence=0.8,
            p=None,
            ml_status=ml_status,
            verified_relationships=0,
            inferred_relationships=0,
            criticality=Criticality.MEDIUM,
            exposure=Exposure.INTERNAL,
            confirmed_controls=(),
        ),
    )
