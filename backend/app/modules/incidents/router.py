from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.incidents.schemas import (
    IncidentCreate,
    IncidentDetail,
    IncidentFilters,
    IncidentNoteCreate,
    IncidentPage,
    IncidentUpdate,
    TimelineEntryOut,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])

Reader = Annotated[CurrentUser, Depends(require(Permission.INCIDENT_READ))]
Writer = Annotated[CurrentUser, Depends(require(Permission.INCIDENT_WRITE))]


@router.get("", responses=error_responses(401, 403, 422, 429))
def list_incidents(filters: Annotated[IncidentFilters, Query()], user: Reader) -> IncidentPage:
    """Newest first."""
    raise NotImplementedYet


@router.post("", status_code=201, responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def create_incident(body: IncidentCreate, user: Writer) -> IncidentDetail:
    """Promote alerts by hand. 409 if one already belongs to an incident."""
    raise NotImplementedYet


@router.get("/{incident_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_incident(incident_id: UUID, user: Reader) -> IncidentDetail:
    raise NotImplementedYet


@router.patch("/{incident_id}", responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def update_incident(incident_id: UUID, body: IncidentUpdate, user: Writer) -> IncidentDetail:
    """409 for a stale `version` or a transition that is not allowed."""
    raise NotImplementedYet


@router.post(
    "/{incident_id}/notes",
    status_code=201,
    responses=error_responses(401, 403, 404, 413, 422, 429),
)
def add_incident_note(
    incident_id: UUID, body: IncidentNoteCreate, user: Writer
) -> TimelineEntryOut:
    raise NotImplementedYet
