from base64 import b64decode, urlsafe_b64encode
from typing import Annotated

from pydantic import AwareDatetime, Field, TypeAdapter
from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.contracts.events import Event
from app.contracts.pipeline import DeviceContext, EnrichedEvent
from app.core.errors import ApiError
from app.models import Device, StoredEvent
from app.modules.events.schemas import EventFilters, EventOut, EventPage

Cursor = TypeAdapter(tuple[AwareDatetime, Annotated[int, Field(gt=0, lt=2**63)]])


def enriched(row: StoredEvent, device: Device) -> EnrichedEvent:
    return EnrichedEvent(
        id=row.id,
        received_at=row.received_at,
        event=Event.model_validate(row.payload),
        device=DeviceContext.model_validate(device, from_attributes=True),
    )


def enrich(db: Session, batch_id: int) -> list[EnrichedEvent]:
    query = (
        select(StoredEvent, Device)
        .join(Device)
        .where(StoredEvent.ingest_batch_id == batch_id)
        .order_by(StoredEvent.occurred_at, StoredEvent.id)
    )
    return [enriched(row, device) for row, device in db.execute(query)]


def page(db: Session, filters: EventFilters) -> EventPage:
    query = select(StoredEvent, Device.hostname).join(Device)
    if filters.device_id:
        query = query.where(StoredEvent.device_id == filters.device_id)
    if filters.category:
        query = query.where(StoredEvent.category == filters.category)
    if filters.occurred_from:
        query = query.where(StoredEvent.occurred_at >= filters.occurred_from)
    if filters.occurred_to:
        query = query.where(StoredEvent.occurred_at < filters.occurred_to)
    if filters.cursor is not None:
        try:
            key = Cursor.validate_json(b64decode(filters.cursor, altchars=b"-_", validate=True))
        except ValueError as exc:
            raise ApiError(422, "invalid_cursor", "Invalid event cursor") from exc
        query = query.where(tuple_(StoredEvent.occurred_at, StoredEvent.id) < key)
    rows = db.execute(
        query.order_by(StoredEvent.occurred_at.desc(), StoredEvent.id.desc()).limit(
            filters.limit + 1
        )
    ).all()
    items = [
        EventOut.model_validate({**vars(row), "device_hostname": hostname})
        for row, hostname in rows[: filters.limit]
    ]
    cursor = None
    if len(rows) > filters.limit:
        last = items[-1]
        cursor = urlsafe_b64encode(Cursor.dump_json((last.occurred_at, last.id))).decode()
    return EventPage(items=items, next_cursor=cursor)
