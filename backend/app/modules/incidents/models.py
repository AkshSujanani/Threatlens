from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Numeric, text
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import IncidentState, RiskLevel
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, UpdatedAt, UuidPk, enum_check


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[UuidPk]
    number: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    title: Mapped[str]
    # Highest member alert
    risk_score: Mapped[float] = mapped_column(Numeric(4, 1, asdecimal=False))
    risk_level: Mapped[RiskLevel] = mapped_column(EnumText(RiskLevel))
    state: Mapped[IncidentState] = mapped_column(EnumText(IncidentState), server_default="new")
    assigned_to: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(server_default=text("1"))  # optimistic lock
    last_activity_at: Mapped[CreatedAt]  # alerts attach to incidents active in the last 24 h
    created_at: Mapped[CreatedAt]
    updated_at: Mapped[UpdatedAt]
    closed_at: Mapped[datetime | None]
    closure_reason: Mapped[str | None]

    __table_args__ = (
        enum_check("risk_level", RiskLevel),
        enum_check("state", IncidentState),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score"),
    )


class IncidentTimelineEntry(Base):
    __tablename__ = "incident_timeline"

    id: Mapped[BigIntPk]
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    at: Mapped[CreatedAt]
    actor_type: Mapped[str]
    actor_id: Mapped[str | None]
    kind: Mapped[str]
    from_state: Mapped[IncidentState | None] = mapped_column(EnumText(IncidentState))
    to_state: Mapped[IncidentState | None] = mapped_column(EnumText(IncidentState))
    note: Mapped[str | None]

    __table_args__ = (
        enum_check("from_state", IncidentState),
        enum_check("to_state", IncidentState),
    )
