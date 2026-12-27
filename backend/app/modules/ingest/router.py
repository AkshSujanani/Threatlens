from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.routing import APIRoute

from app.contracts.ingest import MAX_BATCH_BODY_BYTES, EventBatch, EventBatchResult
from app.core.db import DbSession
from app.core.errors import ApiError, error_responses
from app.core.permissions import require_agent
from app.core.security import CurrentAgent
from app.modules.ingest.service import store


class IdentityRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def uncompressed(request: Request) -> Response:
            if "content-encoding" in request.headers:
                raise ApiError(415, "unsupported_media_type", "Content-Encoding is not supported")
            return await handler(request)

        return uncompressed


router = APIRouter(prefix="/agent", tags=["agent"], route_class=IdentityRoute)


@router.post(
    "/events",
    max_body_size=MAX_BATCH_BODY_BYTES,
    responses=error_responses(401, 413, 415, 422, 429),
)
def ingest_events(
    db: DbSession, batch: EventBatch, agent: Annotated[CurrentAgent, Depends(require_agent)]
) -> EventBatchResult:
    """Store a batch. A 200 means every event is committed, a duplicate or rejected."""
    result = store(db, batch, agent)
    db.commit()
    return result
