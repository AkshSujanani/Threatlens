from datetime import datetime
from uuid import UUID

from sqlalchemy import ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import BatchStatus
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, enum_check


class IngestBatch(Base):
    """Stored batch, and also the detection queue the worker claims from."""

    __tablename__ = "ingest_batches"

    id: Mapped[BigIntPk]
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    batch_id: Mapped[UUID]
    schema_version: Mapped[str]
    event_count: Mapped[int]
    sent_at: Mapped[datetime]
    received_at: Mapped[CreatedAt]
    status: Mapped[BatchStatus] = mapped_column(EnumText(BatchStatus), server_default="queued")
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    lease_until: Mapped[datetime | None]
    last_error: Mapped[str | None]

    __table_args__ = (
        enum_check("status", BatchStatus),
        Index(
            "ix_ingest_batches_pending",
            "id",
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )
