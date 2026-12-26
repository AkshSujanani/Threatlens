from datetime import datetime
from typing import Annotated, Self
from uuid import UUID

from pydantic import Field, model_validator

from app.contracts.enums import IncidentState, RiskLevel
from app.core.schemas import (
    Note,
    Page,
    PageParams,
    RequestModel,
    ResponseModel,
    RiskScoreValue,
    UserRef,
)
from app.modules.alerts.schemas import AlertSummary


class IncidentSummary(ResponseModel):
    id: UUID
    number: int
    title: str
    risk_score: RiskScoreValue  # highest member alert
    risk_level: RiskLevel
    state: IncidentState
    version: int  # send back in IncidentUpdate
    assigned_to: UserRef | None
    alert_count: int
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None


class IncidentPage(Page[IncidentSummary]):
    pass


class IncidentFilters(PageParams):
    state: IncidentState | None = None
    risk_level: RiskLevel | None = None


class TimelineEntryOut(ResponseModel):
    id: int
    at: datetime
    actor_type: str
    actor_id: str | None
    actor_label: str  # an email address, or "System"
    kind: str
    from_state: IncidentState | None
    to_state: IncidentState | None
    note: str | None


class IncidentDetail(IncidentSummary):
    closure_reason: str | None
    alerts: list[AlertSummary]
    timeline: list[TimelineEntryOut]  # oldest first


class IncidentCreate(RequestModel):
    alert_ids: list[UUID] = Field(min_length=1, max_length=100)
    title: Annotated[str, Field(min_length=1, max_length=200)] | None = None


class IncidentUpdate(RequestModel):
    """`note` is the closure reason when closing, and the reason when reopening."""

    version: int = Field(ge=1)
    state: IncidentState | None = None
    note: Note | None = None
    assign_to_me: bool = False

    @model_validator(mode="after")
    def _check_change(self) -> Self:
        if self.state is None and not self.assign_to_me:
            raise ValueError("send a new state, or assign_to_me")
        return self


class IncidentNoteCreate(RequestModel):
    note: Note
