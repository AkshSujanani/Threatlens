from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any
from uuid import UUID

from sqlalchemy import ForeignKey, Index, UniqueConstraint, desc, text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import Outcome
from app.contracts.events import Category
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, enum_check


class StoredEvent(Base):
    """A stored `contracts.events.Event`. The typed columns repeat what queries filter on."""

    __tablename__ = "events"

    id: Mapped[BigIntPk]
    ingest_batch_id: Mapped[int] = mapped_column(ForeignKey("ingest_batches.id"), index=True)
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"))
    event_id: Mapped[UUID]
    schema_version: Mapped[str]
    occurred_at: Mapped[datetime]
    received_at: Mapped[CreatedAt]
    category: Mapped[Category] = mapped_column(EnumText(Category))
    action: Mapped[str]
    outcome: Mapped[Outcome] = mapped_column(EnumText(Outcome))
    synthetic: Mapped[bool] = mapped_column(server_default=text("false"))
    source_channel: Mapped[str | None]
    source_code: Mapped[str | None]
    actor_name: Mapped[str | None]
    target_user_name: Mapped[str | None]
    src_ip: Mapped[IPv4Address | IPv6Address | None] = mapped_column(INET)
    process_name: Mapped[str | None]
    payload: Mapped[dict[str, Any]]

    __table_args__ = (
        # Composite on purpose: event_id alone would let one device suppress another's events (R9).
        UniqueConstraint("device_id", "event_id"),
        enum_check("category", Category),
        enum_check("outcome", Outcome),
        Index("ix_events_device_id_occurred_at", "device_id", desc("occurred_at")),
        Index("ix_events_category_action_occurred_at", "category", "action", desc("occurred_at")),
        Index("ix_events_received_at", "received_at", postgresql_using="brin"),
    )
