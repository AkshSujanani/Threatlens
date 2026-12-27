"""Keep one snapshot per change, including when lifecycle services also write history."""

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, RiskLevel, RiskSubject
from app.contracts.pipeline import RISK_VERSION, RiskResult
from app.models import Alert, Incident, RiskScore


def _append(
    db: Session,
    subject: RiskSubject,
    subject_id: UUID,
    score: float,
    level: RiskLevel,
    factors: dict[str, Any],
    version: str = RISK_VERSION,
) -> None:
    latest = db.scalar(
        select(RiskScore)
        .where(RiskScore.subject_type == subject, RiskScore.subject_id == subject_id)
        .order_by(RiskScore.id.desc())
        .limit(1)
    )
    if latest and (latest.score, latest.level, latest.factors, latest.risk_version) == (
        score,
        level,
        factors,
        version,
    ):
        return
    db.add(
        RiskScore(
            subject_type=subject,
            subject_id=subject_id,
            score=score,
            level=level,
            risk_version=version,
            factors=factors,
        )
    )


def append_alert(db: Session, alert: Alert, risk: RiskResult) -> None:
    _append(
        db, RiskSubject.ALERT, alert.id, risk.score, risk.level, risk.factors(), risk.risk_version
    )


def append_device(db: Session, device_id: UUID) -> None:
    highest = db.scalar(
        select(Alert)
        .where(Alert.device_id == device_id, Alert.status != AlertStatus.CLOSED)
        .order_by(Alert.risk_score.desc(), Alert.id)
        .limit(1)
    )
    _append(
        db,
        RiskSubject.DEVICE,
        device_id,
        highest.risk_score if highest else 0.0,
        highest.risk_level if highest else RiskLevel.LOW,
        {"top_alert_id": str(highest.id) if highest else None},
    )


def append_incident(db: Session, incident: Incident) -> None:
    highest = db.scalar(
        select(Alert.id)
        .where(Alert.incident_id == incident.id)
        .order_by(Alert.risk_score.desc(), Alert.id)
        .limit(1)
    )
    _append(
        db,
        RiskSubject.INCIDENT,
        incident.id,
        incident.risk_score,
        incident.risk_level,
        {"top_alert_id": str(highest) if highest else None},
    )
