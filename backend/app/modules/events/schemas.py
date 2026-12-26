from datetime import datetime
from typing import Any, Self
from uuid import UUID

from pydantic import AwareDatetime, IPvAnyAddress, model_validator

from app.contracts.enums import Outcome
from app.contracts.events import Category
from app.core.schemas import Page, PageParams, ResponseModel


class EventOut(ResponseModel):
    id: int
    event_id: UUID
    device_id: UUID
    device_hostname: str
    occurred_at: datetime
    received_at: datetime
    category: Category
    action: str
    outcome: Outcome
    synthetic: bool
    source_channel: str | None
    source_code: str | None
    actor_name: str | None
    target_user_name: str | None
    src_ip: IPvAnyAddress | None
    process_name: str | None
    payload: dict[str, Any]  # the stored contracts.events.Event


class EventPage(Page[EventOut]):
    pass


class EventFilters(PageParams):
    device_id: UUID | None = None
    category: Category | None = None
    occurred_from: AwareDatetime | None = None  # inclusive
    occurred_to: AwareDatetime | None = None  # exclusive

    @model_validator(mode="after")
    def _check_range(self) -> Self:
        if self.occurred_from and self.occurred_to and self.occurred_from >= self.occurred_to:
            raise ValueError("occurred_from must be before occurred_to")
        return self
