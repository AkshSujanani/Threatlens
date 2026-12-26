"""Batch envelope for POST /api/v1/agent/events. Frozen in Phase 0.

The envelope is strict, so a bad one gives 422. The events inside it are *not* validated here:
each one is checked separately so that a single bad event never sinks a batch (R13, R15).
"""

from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    GetJsonSchemaHandler,
    TypeAdapter,
)
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema

from app.contracts.enums import RejectionCode
from app.contracts.events import Event

SCHEMA_VERSION = "1.0"
MAX_EVENTS_PER_BATCH = 500
MAX_EVENT_BYTES = 65_536  # per event, serialized; above this: event_too_large
MAX_BATCH_BODY_BYTES = 1_048_576  # whole body; above this: 413

event_adapter: TypeAdapter[Event] = TypeAdapter(Event)


class _DocumentedAsEvent:
    """Publish the Event schema in OpenAPI while leaving the value unvalidated."""

    def __get_pydantic_json_schema__(
        self, _schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(Event.__pydantic_core_schema__)


RawEvent = Annotated[Any, _DocumentedAsEvent()]


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    batch_id: UUID
    sent_at: AwareDatetime
    events: list[RawEvent] = Field(min_length=1, max_length=MAX_EVENTS_PER_BATCH)


class RejectedEvent(BaseModel):
    index: int
    event_id: UUID | None  # None when the event had no usable ID
    code: RejectionCode


class EventBatchResult(BaseModel):
    accepted: list[UUID]
    duplicates: list[UUID]
    rejected: list[RejectedEvent]
