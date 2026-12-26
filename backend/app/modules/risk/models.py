from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, Index, Numeric
from sqlalchemy.orm import Mapped, mapped_column

from app.contracts.enums import RiskLevel, RiskSubject
from app.core.db import Base, BigIntPk, CreatedAt, EnumText, enum_check


class RiskScore(Base):
    """Insert-only history. The newest row for a subject is its current score."""

    __tablename__ = "risk_scores"

    id: Mapped[BigIntPk]
    subject_type: Mapped[RiskSubject] = mapped_column(EnumText(RiskSubject))
    subject_id: Mapped[UUID]
    risk_version: Mapped[str]
    score: Mapped[float] = mapped_column(Numeric(4, 1, asdecimal=False))
    level: Mapped[RiskLevel] = mapped_column(EnumText(RiskLevel))
    # For an alert: {"inputs": RiskInput, "breakdown": RiskBreakdown} from contracts.pipeline
    factors: Mapped[dict[str, Any]]
    computed_at: Mapped[CreatedAt]

    __table_args__ = (
        enum_check("subject_type", RiskSubject),
        enum_check("level", RiskLevel),
        CheckConstraint("score BETWEEN 0 AND 100", name="score"),
        Index("ix_risk_scores_subject", "subject_type", "subject_id", "id"),
    )
