from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.core.audit import request_actor
from app.core.db import DbSession
from app.core.errors import error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.alerts import queries, service
from app.modules.alerts.schemas import AlertDetail, AlertFilters, AlertPage, AlertUpdate

router = APIRouter(prefix="/alerts", tags=["alerts"])

Reader = Annotated[CurrentUser, Depends(require(Permission.ALERT_READ))]
Writer = Annotated[CurrentUser, Depends(require(Permission.ALERT_WRITE))]


@router.get("", responses=error_responses(401, 403, 422, 429))
def list_alerts(
    filters: Annotated[AlertFilters, Query()], user: Reader, db: DbSession
) -> AlertPage:
    """Newest first."""
    return queries.list_alerts(db, user, filters)


@router.get("/{alert_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_alert(alert_id: UUID, user: Reader, db: DbSession) -> AlertDetail:
    return queries.get_alert(db, user, alert_id)


@router.patch("/{alert_id}", responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def update_alert(
    alert_id: UUID, body: AlertUpdate, user: Writer, request: Request, db: DbSession
) -> AlertDetail:
    """Reopening gives 409 while another alert with the same group key is open."""
    service.update_alert(db, request_actor(request, "user", user.id), alert_id, body)
    return queries.get_alert(db, user, alert_id)
