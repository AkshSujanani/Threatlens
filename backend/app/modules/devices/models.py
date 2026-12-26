from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, LargeBinary, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import (
    ConfirmedControl,
    Criticality,
    DeviceKind,
    DeviceStatus,
    Exposure,
    Platform,
)
from app.core.db import Base, CreatedAt, EnumText, UuidPk, enum_check


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[UuidPk]
    hostname: Mapped[str]
    platform: Mapped[Platform] = mapped_column(EnumText(Platform), server_default="windows")
    kind: Mapped[DeviceKind] = mapped_column(EnumText(DeviceKind))
    os_version: Mapped[str]
    agent_version: Mapped[str]
    status: Mapped[DeviceStatus] = mapped_column(EnumText(DeviceStatus), server_default="active")
    criticality: Mapped[Criticality] = mapped_column(EnumText(Criticality), server_default="medium")
    exposure: Mapped[Exposure] = mapped_column(EnumText(Exposure), server_default="internal")
    # JSON array of ConfirmedControl values
    confirmed_controls: Mapped[list[ConfirmedControl]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb")
    )
    owner_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"), index=True)
    utc_offset_minutes: Mapped[int | None]
    # Latest heartbeat, in the shape of devices.schemas.AgentHealth
    agent_health: Mapped[dict[str, Any] | None]
    consent_version: Mapped[str]
    consented_at: Mapped[datetime]
    last_seen_at: Mapped[datetime | None]
    created_at: Mapped[CreatedAt]

    __table_args__ = (
        enum_check("platform", Platform),
        enum_check("kind", DeviceKind),
        enum_check("status", DeviceStatus),
        enum_check("criticality", Criticality),
        enum_check("exposure", Exposure),
        CheckConstraint("jsonb_typeof(confirmed_controls) = 'array'", name="confirmed_controls"),
        CheckConstraint("utc_offset_minutes BETWEEN -840 AND 840", name="utc_offset_minutes"),
    )


class EnrolmentToken(Base):
    __tablename__ = "enrolment_tokens"

    id: Mapped[UuidPk]
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    kind: Mapped[DeviceKind] = mapped_column(EnumText(DeviceKind))
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[CreatedAt]
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    device_id: Mapped[UUID | None] = mapped_column(ForeignKey("devices.id"))

    __table_args__ = (enum_check("kind", DeviceKind),)


class AgentCredential(Base):
    """`id` is the credential_id inside `tld_<credential_id>_<secret>`."""

    __tablename__ = "agent_credentials"

    id: Mapped[UuidPk]
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    secret_hash: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[CreatedAt]
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
