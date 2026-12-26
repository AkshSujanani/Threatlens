from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, Numeric, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import UniqueConstraint

from app.contracts.enums import (
    AlertStatus,
    MlStatus,
    RelationshipType,
    RiskLevel,
    Severity,
    Verdict,
)
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, UpdatedAt, UuidPk, enum_check


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[UuidPk]
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    group_key: Mapped[str]  # contracts.pipeline.make_group_key (R20)
    rule_id: Mapped[str | None]  # None for an ML-only alert
    title: Mapped[str]
    severity: Mapped[Severity] = mapped_column(EnumText(Severity))
    risk_score: Mapped[float] = mapped_column(Numeric(4, 1, asdecimal=False))
    risk_level: Mapped[RiskLevel] = mapped_column(EnumText(RiskLevel))
    ml_status: Mapped[MlStatus] = mapped_column(EnumText(MlStatus))
    status: Mapped[AlertStatus] = mapped_column(EnumText(AlertStatus), server_default="open")
    verdict: Mapped[Verdict | None] = mapped_column(EnumText(Verdict))
    note: Mapped[str | None]
    # Counted from finding_events, never incremented (R20)
    event_count: Mapped[int] = mapped_column(server_default=text("0"))
    suppressed_count: Mapped[int] = mapped_column(server_default=text("0"))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id"), index=True)
    assigned_to: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[CreatedAt]
    updated_at: Mapped[UpdatedAt]
    closed_at: Mapped[datetime | None]  # starts the 60-minute suppression window (R21)

    __table_args__ = (
        enum_check("severity", Severity),
        enum_check("risk_level", RiskLevel),
        enum_check("ml_status", MlStatus),
        enum_check("status", AlertStatus),
        enum_check("verdict", Verdict),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score"),
        CheckConstraint(
            "status <> 'closed' OR (verdict IS NOT NULL AND closed_at IS NOT NULL)", name="closed"
        ),
        Index(
            "uq_alerts_group_key_not_closed",
            "group_key",
            unique=True,
            postgresql_where=text("status <> 'closed'"),
        ),
        Index("ix_alerts_group_key_closed_at", "group_key", "closed_at"),
    )


class AlertFinding(Base):
    __tablename__ = "alert_findings"

    alert_id: Mapped[UUID] = mapped_column(ForeignKey("alerts.id"), primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), primary_key=True, index=True)


class AlertRelationship(Base):
    __tablename__ = "alert_relationships"

    id: Mapped[BigIntPk]
    from_alert_id: Mapped[UUID] = mapped_column(ForeignKey("alerts.id"))
    to_alert_id: Mapped[UUID] = mapped_column(ForeignKey("alerts.id"), index=True)
    type: Mapped[RelationshipType] = mapped_column(EnumText(RelationshipType))
    basis: Mapped[str]  # for example "logon_id", "user_sid", "sequence", "same_device_30m"
    evidence_event_ids: Mapped[list[int]] = mapped_column(ARRAY(BigInteger))  # events.id values
    created_by_rule: Mapped[str | None]
    created_at: Mapped[CreatedAt]

    __table_args__ = (
        enum_check("type", RelationshipType),
        CheckConstraint("from_alert_id <> to_alert_id", name="distinct_alerts"),
        UniqueConstraint("from_alert_id", "to_alert_id", "type", "basis"),
    )
