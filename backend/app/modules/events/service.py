"""Event queries. Phase 1 (pipeline) implements it."""

from sqlalchemy.orm import Session

from app.contracts.pipeline import EnrichedEvent


def enrich(db: Session, batch_id: int) -> list[EnrichedEvent]:
    raise NotImplementedError
