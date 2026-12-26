"""Alert lifecycle. Phase 1 (platform) implements it."""

from sqlalchemy.orm import Session

from app.contracts.pipeline import RiskResult
from app.modules.alerts.models import Alert
from app.modules.detection.models import Finding


def raise_or_update_alert(db: Session, finding: Finding, risk: RiskResult) -> Alert:
    raise NotImplementedError
