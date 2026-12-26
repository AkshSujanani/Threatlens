"""Rule evaluation and findings. Phase 1 (pipeline) implements it."""

from sqlalchemy.orm import Session

from app.contracts.pipeline import CorrelationState, EnrichedEvent, FindingDraft
from app.modules.detection.models import Finding


def evaluate_rules(events: list[EnrichedEvent], state: CorrelationState) -> list[FindingDraft]:
    raise NotImplementedError


def record_finding(db: Session, draft: FindingDraft) -> Finding:
    raise NotImplementedError
