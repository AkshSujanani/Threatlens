from typing import Annotated

from fastapi import APIRouter, Depends

from app.contracts.ingest import MAX_BATCH_BODY_BYTES, EventBatch, EventBatchResult
from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import require_agent
from app.core.security import CurrentAgent

router = APIRouter(prefix="/agent", tags=["agent"])


@router.post(
    "/events",
    max_body_size=MAX_BATCH_BODY_BYTES,
    responses=error_responses(401, 413, 415, 422, 429),
)
def ingest_events(
    batch: EventBatch, agent: Annotated[CurrentAgent, Depends(require_agent)]
) -> EventBatchResult:
    """Store a batch. A 200 means every event is committed, a duplicate or rejected."""
    raise NotImplementedYet
