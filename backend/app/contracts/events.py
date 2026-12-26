"""Wire event contract (schema_version "1.0"). Frozen in Phase 0.

There is deliberately no `schema_version`, device, platform or raw data on an event: the version
is sent once per batch, and the device always comes from the agent's credential (R3, R4, R5, R8).
The golden files in shared/examples/events/ must stay valid against this model.
"""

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

S = Annotated[str, Field(max_length=1024)]


class M(BaseModel):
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


class Source(M):
    collector: Literal["eventlog", "poll", "agent"]
    channel: S | None = None
    provider: S | None = None
    code: S | None = None
    record_id: int | None = None


class User(M):
    name: S | None = None
    domain: S | None = None
    sid: S | None = None
    logon_id: S | None = None


class Auth(M):
    logon_type: int | None = None
    status: S | None = None
    sub_status: S | None = None


class Parent(M):
    pid: int | None = None
    name: S | None = None
    path: S | None = None


class Process(M):
    pid: int | None = None
    name: S | None = None
    path: S | None = None
    command_line: S | None = None  # "redacted" mode only
    encoded_command: bool | None = None  # None = command line not available
    started_at: AwareDatetime | None = None
    parent: Parent | None = None


class Group(M):
    name: S | None = None
    sid: S | None = None


class Service(M):
    name: S | None = None
    path: S | None = None
    start_type: S | None = None
    account: S | None = None


class Task(M):
    name: S | None = None
    command: S | None = None  # executable path, no arguments


class Endpoint(M):
    ip: IPvAnyAddress | None = None
    port: int | None = Field(None, ge=0, le=65535)


class Network(M):
    protocol: S | None = None
    direction: S | None = None
    state: S | None = None


class Control(M):
    product: S | None = None
    setting: S | None = None
    old_value: S | None = None
    new_value: S | None = None
    threat_name: S | None = None


REQUIRED = {
    "authentication": "target_user",
    "process": "process",
    "service": "service",
    "scheduled_task": "task",
    "network": "dst",
    "security_control": "control",
}


class Event(M):
    event_id: UUID
    occurred_at: AwareDatetime
    category: Category
    action: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    synthetic: bool = False
    source: Source
    actor: User | None = None  # who did it
    target_user: User | None = None  # who logged on, or who it was done to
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
        need = REQUIRED.get(self.category)
        if need and getattr(self, need) is None:
            raise ValueError(f"category {self.category} requires {need}")
        return self
