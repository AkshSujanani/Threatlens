from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.alerts.schemas import AlertDetail, AlertFilters, AlertPage, AlertUpdate

router = APIRouter(prefix="/alerts", tags=["alerts"])

Reader = Annotated[CurrentUser, Depends(require(Permission.ALERT_READ))]
Writer = Annotated[CurrentUser, Depends(require(Permission.ALERT_WRITE))]


@router.get("", responses=error_responses(401, 403, 422, 429))
def list_alerts(filters: Annotated[AlertFilters, Query()], user: Reader) -> AlertPage:
    """Newest first."""
    raise NotImplementedYet


@router.get("/{alert_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_alert(alert_id: UUID, user: Reader) -> AlertDetail:
    raise NotImplementedYet


@router.patch("/{alert_id}", responses=error_responses(401, 403, 404, 409, 413, 422, 429))
def update_alert(alert_id: UUID, body: AlertUpdate, user: Writer) -> AlertDetail:
    """Reopening gives 409 while another alert with the same group key is open."""
    raise NotImplementedYet
