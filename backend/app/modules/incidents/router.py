from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.core.audit import request_actor
from app.core.db import DbSession
from app.core.errors import error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.incidents import queries, service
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
def list_incidents(
    filters: Annotated[IncidentFilters, Query()], user: Reader, db: DbSession
) -> IncidentPage:
    """Newest first."""
    return queries.list_incidents(db, user, filters)


@router.post("", status_code=201, responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def create_incident(
    body: IncidentCreate, user: Writer, request: Request, db: DbSession
) -> IncidentDetail:
    """Promote alerts by hand. 409 if one already belongs to an incident."""
    incident_id = service.create_incident(db, request_actor(request, "user", user.id), body)
    return queries.get_incident(db, user, incident_id)


@router.get("/{incident_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_incident(incident_id: UUID, user: Reader, db: DbSession) -> IncidentDetail:
    return queries.get_incident(db, user, incident_id)


@router.patch("/{incident_id}", responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def update_incident(
    incident_id: UUID, body: IncidentUpdate, user: Writer, request: Request, db: DbSession
) -> IncidentDetail:
    """409 for a stale `version` or a transition that is not allowed."""
    actor = request_actor(request, "user", user.id)
    service.update_incident(db, actor, user, incident_id, body)
    return queries.get_incident(db, user, incident_id)


@router.post(
    "/{incident_id}/notes",
    status_code=201,
    responses=error_responses(401, 403, 404, 413, 422, 429),
)
def add_incident_note(
    incident_id: UUID, body: IncidentNoteCreate, user: Writer, request: Request, db: DbSession
) -> TimelineEntryOut:
    actor = request_actor(request, "user", user.id)
    entry = service.add_note(db, actor, incident_id, body.note)
    return queries.to_timeline(db, [entry])[0]
