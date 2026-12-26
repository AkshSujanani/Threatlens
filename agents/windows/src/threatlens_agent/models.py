"""Strict wire contract models matching shared/examples/events/ (schema_version "1.0")."""

from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    model_validator,
)

BoundedStr = Annotated[str, Field(max_length=1024)]


class WireModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Category(StrEnum):
    AUTHENTICATION = "authentication"
    ACCOUNT = "account"
    PROCESS = "process"
    SERVICE = "service"
    SCHEDULED_TASK = "scheduled_task"
    NETWORK = "network"
    SECURITY_CONTROL = "security_control"
    AUDIT_LOG = "audit_log"
    AGENT = "agent"


class CollectorHealth(StrEnum):
    OK = "ok"
    ACCESS_DENIED = "access_denied"
    AUDIT_DISABLED = "audit_disabled"
    GAP = "gap"
    ERROR = "error"


class CommandLineMode(StrEnum):
    NONE = "none"
    REDACTED = "redacted"


class Source(WireModel):
    collector: Literal["eventlog", "poll", "agent"]
    channel: BoundedStr | None = None
    provider: BoundedStr | None = None
    code: BoundedStr | None = None
    record_id: int | None = None


class User(WireModel):
    name: BoundedStr | None = None
    domain: BoundedStr | None = None
    sid: BoundedStr | None = None
    logon_id: BoundedStr | None = None


class Auth(WireModel):
    logon_type: int | None = None
    status: BoundedStr | None = None
    sub_status: BoundedStr | None = None


class Parent(WireModel):
    pid: int | None = None
    name: BoundedStr | None = None
    path: BoundedStr | None = None


class Process(WireModel):
    pid: int | None = None
    name: BoundedStr | None = None
    path: BoundedStr | None = None
    command_line: BoundedStr | None = None
    encoded_command: bool | None = None
    started_at: AwareDatetime | None = None
    parent: Parent | None = None


class Group(WireModel):
    name: BoundedStr | None = None
    sid: BoundedStr | None = None


class Service(WireModel):
    name: BoundedStr | None = None
    path: BoundedStr | None = None
    start_type: BoundedStr | None = None
    account: BoundedStr | None = None


class Task(WireModel):
    name: BoundedStr | None = None
    command: BoundedStr | None = None


class Endpoint(WireModel):
    ip: IPvAnyAddress | None = None
    port: int | None = Field(None, ge=0, le=65535)


class Network(WireModel):
    protocol: BoundedStr | None = None
    direction: BoundedStr | None = None
    state: BoundedStr | None = None


class Control(WireModel):
    product: BoundedStr | None = None
    setting: BoundedStr | None = None
    old_value: BoundedStr | None = None
    new_value: BoundedStr | None = None
    threat_name: BoundedStr | None = None


REQUIRED_OBJECTS: dict[str, str] = {
    "authentication": "target_user",
    "process": "process",
    "service": "service",
    "scheduled_task": "task",
    "network": "dst",
    "security_control": "control",
}


class Event(WireModel):
    event_id: UUID
    occurred_at: AwareDatetime
    category: Category
    action: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    synthetic: bool = False
    source: Source
    actor: User | None = None
    target_user: User | None = None
    auth: Auth | None = None
    process: Process | None = None
    group: Group | None = None
    service: Service | None = None
    task: Task | None = None
    src: Endpoint | None = None
    dst: Endpoint | None = None
    network: Network | None = None
    control: Control | None = None

    @model_validator(mode="after")
    def _object_for_category(self) -> Self:
        need = REQUIRED_OBJECTS.get(self.category)
        if need and getattr(self, need) is None:
            raise ValueError(f"category {self.category} requires {need}")
        return self

    def to_wire_dict(self) -> dict[str, object]:
        return self.model_dump(mode="json", exclude_none=True)


class EventBatch(WireModel):
    schema_version: Literal["1.0"] = "1.0"
    batch_id: UUID
    sent_at: AwareDatetime
    events: list[Event] = Field(min_length=1, max_length=500)


class RejectedEvent(WireModel):
    index: int
    event_id: UUID | None = None
    code: str


class EventBatchResult(WireModel):
    accepted: list[UUID]
    duplicates: list[UUID]
    rejected: list[RejectedEvent]


class EnrolRequest(WireModel):
    token: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    os_version: str = Field(min_length=1, max_length=255)
    agent_version: str = Field(min_length=1, max_length=255)
    consent_version: str = Field(min_length=1, max_length=255)


class EnrolResponse(WireModel):
    device_id: UUID
    kind: Literal["endpoint", "simulator"]
    credential: str


class CollectorStatus(WireModel):
    name: str = Field(min_length=1, max_length=255)
    health: CollectorHealth


class HeartbeatRequest(WireModel):
    agent_version: str = Field(min_length=1, max_length=255)
    sent_at: AwareDatetime
    utc_offset_minutes: int = Field(ge=-840, le=840)
    queue_depth: int = Field(ge=0)
    oldest_queued_seconds: int = Field(ge=0)
    dropped_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    command_line_mode: CommandLineMode
    collectors: list[CollectorStatus] = Field(max_length=32)
