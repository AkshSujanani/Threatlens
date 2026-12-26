from datetime import datetime
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, SecretStr, model_validator

from app.contracts.enums import (
    CollectorHealth,
    CommandLineMode,
    ConfirmedControl,
    Criticality,
    DeviceKind,
    DeviceStatus,
    Exposure,
    Platform,
    RiskLevel,
    RuleState,
)
from app.core.schemas import (
    Page,
    PageParams,
    RequestModel,
    ResponseModel,
    RiskScoreValue,
    UserRef,
)

ShortText = Annotated[str, Field(min_length=1, max_length=255)]
Count = Annotated[int, Field(ge=0)]


# Agent side


class EnrolRequest(RequestModel):
    token: SecretStr = Field(min_length=1, max_length=128)  # tle_<43 characters>
    hostname: ShortText
    os_version: ShortText
    agent_version: ShortText
    consent_version: ShortText


class EnrolResponse(ResponseModel):
    device_id: UUID
    kind: DeviceKind
    credential: str  # tld_<credential_id>_<secret>, returned once


class CollectorStatus(RequestModel):
    name: ShortText
    health: CollectorHealth


class HeartbeatRequest(RequestModel):
    agent_version: ShortText
    sent_at: AwareDatetime
    utc_offset_minutes: int = Field(ge=-840, le=840)
    queue_depth: Count
    oldest_queued_seconds: Count
    dropped_count: Count
    rejected_count: Count
    command_line_mode: CommandLineMode
    collectors: list[CollectorStatus] = Field(max_length=32)


# Dashboard side


class CollectorStatusOut(ResponseModel):
    name: str
    health: CollectorHealth


class AgentHealth(ResponseModel):
    """Stored in devices.agent_health from the latest heartbeat."""

    sent_at: datetime
    queue_depth: int
    oldest_queued_seconds: int
    dropped_count: int
    rejected_count: int
    command_line_mode: CommandLineMode
    collectors: list[CollectorStatusOut]


class DeviceRuleStatus(ResponseModel):
    rule_id: str
    state: RuleState
    reason: str | None  # why the rule is blind on this device


class DeviceSummary(ResponseModel):
    id: UUID
    hostname: str
    platform: Platform
    kind: DeviceKind
    os_version: str
    agent_version: str
    status: DeviceStatus
    online: bool  # heard from within 180 seconds
    last_seen_at: datetime | None
    criticality: Criticality
    exposure: Exposure
    owner: UserRef | None
    risk_score: RiskScoreValue  # highest open alert, else 0
    risk_level: RiskLevel
    created_at: datetime


class DeviceDetail(DeviceSummary):
    confirmed_controls: list[ConfirmedControl]
    utc_offset_minutes: int | None
    agent_health: AgentHealth | None  # None before the first heartbeat
    rules: list[DeviceRuleStatus]
    consent_version: str
    consented_at: datetime


class DevicePage(Page[DeviceSummary]):
    pass


class DeviceFilters(PageParams):
    status: DeviceStatus | None = None
    kind: DeviceKind | None = None


class DeviceUpdate(RequestModel):
    """Only the fields that are sent change. `owner_user_id: null` removes the owner."""

    criticality: Criticality | None = None
    exposure: Exposure | None = None
    confirmed_controls: list[ConfirmedControl] | None = Field(None, max_length=2)
    owner_user_id: UUID | None = None  # administrator only

    @model_validator(mode="after")
    def _check_fields(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("send at least one field")
        for name in self.model_fields_set - {"owner_user_id"}:
            if getattr(self, name) is None:
                raise ValueError(f"{name} cannot be null")
        controls = self.confirmed_controls or []
        if len(set(controls)) != len(controls):
            raise ValueError("confirmed_controls must not repeat a control")
        return self


class EnrolmentTokenCreate(RequestModel):
    kind: DeviceKind


class EnrolmentTokenCreated(ResponseModel):
    id: UUID
    kind: DeviceKind
    token: str  # shown once
    expires_at: datetime
