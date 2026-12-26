"""Append-only audit log."""

from ipaddress import IPv4Address, IPv6Address
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, BigIntPk, CreatedAt


class AuditLog(Base):
    """`tl_app` may only SELECT and INSERT, and a trigger blocks changes by every other role."""

    __tablename__ = "audit_log"

    id: Mapped[BigIntPk]
    at: Mapped[CreatedAt]
    actor_type: Mapped[str]
    actor_id: Mapped[str | None]
    action: Mapped[str]
    target_type: Mapped[str]
    target_id: Mapped[str | None]
    outcome: Mapped[str]
    ip: Mapped[IPv4Address | IPv6Address | None] = mapped_column(INET)
    request_id: Mapped[UUID | None]
    detail: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
