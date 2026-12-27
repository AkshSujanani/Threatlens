from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import Role
from app.core.security import CurrentUser, current_user
from app.models import IngestBatch
from app.modules.events.service import enrich
from tests.ingest.support import agent, client, envelope, event


def test_filters_cursor_and_context(db: Session) -> None:
    who = agent(db)
    api = client(db, who)
    now = datetime.now(UTC)
    end = now + timedelta(minutes=1)
    raw = [event("4720", now), event("4720", now), event("4625", now), event("4720", end)]
    assert api.post("/api/v1/agent/events", json=envelope(*raw)).status_code == 200
    batch = db.scalars(select(IngestBatch)).one()
    rows = enrich(db, batch.id)
    assert rows[0].device.id == who.device_id and rows[0].device.utc_offset_minutes == 330
    assert rows[0].device.platform == "windows" and rows[0].device.confirmed_controls == ()
    url = "/api/v1/events"
    assert isinstance(api.app, FastAPI)
    role = Role.USER
    api.app.dependency_overrides[current_user] = lambda: CurrentUser(
        uuid4(), "a@example.com", role, uuid4()
    )
    assert api.get(url).status_code == 403
    role = Role.ANALYST
    params = {
        "limit": "1",
        "category": "account",
        "device_id": str(who.device_id),
        "occurred_from": now.isoformat(),
        "occurred_to": end.isoformat(),
    }
    first = api.get(url, params=params).json()
    assert first["items"][0]["event_id"] == raw[1]["event_id"]
    second = api.get(url, params=params | {"cursor": first["next_cursor"]}).json()
    assert second["items"][0]["event_id"] == raw[0]["event_id"]
    assert second["next_cursor"] is None
    assert api.get(url, params={"cursor": "%"}).status_code == 422
