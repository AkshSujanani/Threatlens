from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.contracts.enums import DeviceKind
from app.core.db import get_db, get_engine
from app.core.security import CurrentAgent, current_agent
from app.main import create_app
from app.models import Device
from tests.test_event_contracts import valid_event


@pytest.fixture
def sessions() -> Iterator[sessionmaker[Session]]:
    with get_engine().connect() as conn:
        tx = conn.begin()
        try:
            yield sessionmaker(
                bind=conn, join_transaction_mode="create_savepoint", expire_on_commit=False
            )
        finally:
            tx.rollback()


@pytest.fixture
def db(sessions: sessionmaker[Session]) -> Iterator[Session]:
    with sessions() as session:
        yield session


def agent(db: Session, kind: DeviceKind = DeviceKind.ENDPOINT) -> CurrentAgent:
    device = Device(
        kind=kind,
        hostname="host",
        os_version="11",
        agent_version="1",
        consent_version="1",
        consented_at=datetime.now(UTC),
        utc_offset_minutes=330,
    )
    db.add(device)
    db.flush()
    return CurrentAgent(device.id, uuid4(), kind)


def client(db: Session, caller: CurrentAgent) -> TestClient:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[current_agent] = lambda: caller
    return TestClient(app)


def event(code: str, at: datetime) -> dict[str, Any]:
    return valid_event(code) | {"event_id": str(uuid4()), "occurred_at": at.isoformat()}


def envelope(*events: Any) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "sent_at": datetime.now(UTC).isoformat(),
        "batch_id": str(uuid4()),
        "events": list(events),
    }
