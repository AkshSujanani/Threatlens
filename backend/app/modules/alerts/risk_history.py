"""Append-only `risk_scores` rows for alerts, devices and incidents. Nothing here commits."""

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, RiskLevel, RiskSubject
from app.contracts.pipeline import RISK_VERSION
from app.modules.alerts.models import Alert
from app.modules.risk.models import RiskScore


def latest_risk_score(db: Session, subject: RiskSubject, subject_id: UUID) -> RiskScore | None:
    return db.scalars(
        select(RiskScore)
        .where(RiskScore.subject_type == subject, RiskScore.subject_id == subject_id)
        .order_by(RiskScore.id.desc())
        .limit(1)
    ).one_or_none()


def record_risk_score(
    db: Session,
    subject: RiskSubject,
    subject_id: UUID,
    score: float,
    level: RiskLevel,
    factors: dict[str, Any],
    risk_version: str = RISK_VERSION,
) -> None:
    """Add a row unless the newest one already says the same, so a retry adds nothing."""
    latest = latest_risk_score(db, subject, subject_id)
    if latest is not None and (
        (latest.score, latest.level, latest.risk_version, latest.factors)
        == (score, level, risk_version, factors)
    ):
        return
    db.add(
        RiskScore(
            subject_type=subject,
            subject_id=subject_id,
            risk_version=risk_version,
            score=score,
            level=level,
            factors=factors,
        )
    )
    db.flush()


def refresh_device_risk(db: Session, device_id: UUID) -> None:
    """Device risk is its highest alert that is not closed, else 0 (R32)."""
    top = db.execute(
        select(Alert.id, Alert.risk_score, Alert.risk_level)
        .where(Alert.device_id == device_id, Alert.status != AlertStatus.CLOSED)
        .order_by(Alert.risk_score.desc(), Alert.id)
        .limit(1)
    ).one_or_none()
    if top is None:
        record_risk_score(
            db, RiskSubject.DEVICE, device_id, 0.0, RiskLevel.LOW, {"top_alert_id": None}
        )
        return
    factors = {"top_alert_id": str(top.id)}
    record_risk_score(db, RiskSubject.DEVICE, device_id, top.risk_score, top.risk_level, factors)
