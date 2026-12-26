"""Incident lifecycle. Phase 1 (platform) implements it."""

from sqlalchemy.orm import Session

from app.modules.alerts.models import Alert
from app.modules.incidents.models import Incident


def promote_if_needed(db: Session, alert: Alert) -> Incident | None:
    raise NotImplementedError
