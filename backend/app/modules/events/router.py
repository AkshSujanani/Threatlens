from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.events.schemas import EventFilters, EventPage

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", responses=error_responses(401, 403, 422, 429))
def list_events(
    filters: Annotated[EventFilters, Query()],
    user: Annotated[CurrentUser, Depends(require(Permission.EVENT_READ))],
) -> EventPage:
    """Newest first."""
    raise NotImplementedYet
