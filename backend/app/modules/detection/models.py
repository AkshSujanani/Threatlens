from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, Double, ForeignKey, Index, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import FindingSource, ModelState, Severity
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, UuidPk, enum_check


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[UuidPk]
    name: Mapped[str]
    version: Mapped[str]
    algorithm: Mapped[str]
    state: Mapped[ModelState] = mapped_column(EnumText(ModelState))
    feature_schema: Mapped[dict[str, Any]]
    params: Mapped[dict[str, Any]]  # seed, window size, library versions, training range
    metrics: Mapped[dict[str, Any]]
    calibration: Mapped[list[float]] = mapped_column(ARRAY(Double))  # sorted raw scores
    artifact_path: Mapped[str]
    artifact_sha256: Mapped[str]
    sklearn_version: Mapped[str]
    trained_at: Mapped[datetime]
    is_active: Mapped[bool] = mapped_column(server_default=text("false"))

    __table_args__ = (
        UniqueConstraint("name", "version"),
        enum_check("state", ModelState),
        Index("uq_model_versions_active", "name", unique=True, postgresql_where=text("is_active")),
    )


class MlWindow(Base):
    """One device and one clock-aligned 15-minute window. Scores stay null without a model."""

    __tablename__ = "ml_windows"

    id: Mapped[BigIntPk]
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"))
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    features: Mapped[dict[str, Any]]
    raw_score: Mapped[float | None] = mapped_column(Double)
    p: Mapped[float | None] = mapped_column(Double)  # rank, not a probability of attack
    model_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("model_versions.id"))
    created_at: Mapped[CreatedAt]

    __table_args__ = (
        UniqueConstraint("device_id", "window_start"),
        CheckConstraint("window_end > window_start", name="window_order"),
        CheckConstraint("p BETWEEN 0 AND 1", name="p"),
    )


class Finding(Base):
    """One detection. `dedup_key` makes a worker retry write nothing new (R20)."""

    __tablename__ = "findings"

    id: Mapped[BigIntPk]
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    source: Mapped[FindingSource] = mapped_column(EnumText(FindingSource))
    rule_id: Mapped[str | None]
    model_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("model_versions.id"))
    entity: Mapped[str]  # main entity, "-" when the rule has none; part of alerts.group_key
    dedup_key: Mapped[str] = mapped_column(unique=True)
    severity: Mapped[Severity] = mapped_column(EnumText(Severity))
    confidence: Mapped[float] = mapped_column(Double)
    anomaly_score: Mapped[float | None] = mapped_column(Double)
    title: Mapped[str]
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB)
    attack_techniques: Mapped[list[str]] = mapped_column(
        ARRAY(Text), server_default=text("'{}'::text[]")
    )
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    event_count: Mapped[int]
    created_at: Mapped[CreatedAt]

    __table_args__ = (
        enum_check("source", FindingSource),
        enum_check("severity", Severity),
        CheckConstraint("(source = 'rule') = (rule_id IS NOT NULL)", name="rule_id"),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence"),
    )


class FindingEvent(Base):
    """Evidence link. It goes away with the event when retention deletes the event."""

    __tablename__ = "finding_events"

    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), primary_key=True)
    event_id: Mapped[int] = mapped_column(
        ForeignKey("events.id", ondelete="CASCADE"), primary_key=True, index=True
    )
