import json
import logging
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.contracts.enums import DeviceKind, RejectionCode
from app.contracts.events import Event
from app.contracts.ingest import (
    MAX_EVENT_BYTES,
    EventBatch,
    EventBatchResult,
    RejectedEvent,
    event_adapter,
)
from app.core.security import CurrentAgent
from app.models import IngestBatch, StoredEvent

logger = logging.getLogger(__name__)


def clean(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    return value


def validate(raw: Any, kind: DeviceKind) -> Event | RejectionCode:
    try:
        encoded = json.dumps(raw, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode()) > MAX_EVENT_BYTES:
            return RejectionCode.EVENT_TOO_LARGE
        event = event_adapter.validate_python(clean(raw))
        # UTC normalization must fit the range supported by the DB driver.
        event.occurred_at.utctimetuple()
    except ValueError, OverflowError, RecursionError:
        return RejectionCode.INVALID_EVENT
    if event.synthetic != (kind == DeviceKind.SIMULATOR):
        return RejectionCode.SYNTHETIC_MISMATCH
    return event


def event_row(event: Event) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "occurred_at": event.occurred_at,
        "category": event.category,
        "action": event.action,
        "outcome": event.outcome,
        "synthetic": event.synthetic,
        "source_channel": event.source.channel,
        "source_code": event.source.code,
        "actor_name": event.actor and event.actor.name,
        "target_user_name": event.target_user and event.target_user.name,
        "src_ip": event.src and event.src.ip,
        "process_name": event.process and event.process.name,
        "payload": event.model_dump(mode="json", exclude_none=True),
    }


def store(db: Session, batch: EventBatch, agent: CurrentAgent) -> EventBatchResult:
    result = EventBatchResult(accepted=[], duplicates=[], rejected=[])
    valid = []
    for index, raw in enumerate(batch.events):
        event = validate(raw, agent.kind)
        if isinstance(event, Event):
            valid.append(event)
            continue
        try:
            event_id = UUID(str(raw.get("event_id"))) if isinstance(raw, dict) else None
        except ValueError:
            event_id = None
        result.rejected.append(RejectedEvent(index=index, event_id=event_id, code=event))
    if not valid:
        return result

    queue = IngestBatch(
        device_id=agent.device_id,
        batch_id=batch.batch_id,
        schema_version=batch.schema_version,
        sent_at=batch.sent_at,
        event_count=0,
    )
    db.add(queue)
    db.flush()
    skew = queue.received_at - queue.sent_at
    if abs(skew) > timedelta(minutes=5):
        logger.warning(
            "batch_clock_skew", extra={"batch_pk": queue.id, "skew_seconds": skew.total_seconds()}
        )
    rows = [
        dict(
            **event_row(e),
            device_id=agent.device_id,
            ingest_batch_id=queue.id,
            schema_version=batch.schema_version,
        )
        for e in valid
    ]
    statement = (
        insert(StoredEvent)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["device_id", "event_id"])
        .returning(StoredEvent.event_id)
    )
    inserted = set(db.scalars(statement))
    for item in valid:
        if item.event_id in inserted:
            result.accepted.append(item.event_id)
            inserted.remove(item.event_id)
        else:
            result.duplicates.append(item.event_id)
    queue.event_count = len(result.accepted)
    if not queue.event_count:
        db.delete(queue)
    return result
