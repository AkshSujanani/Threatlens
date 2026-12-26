from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.dashboard.schemas import (
    AuditLogFilters,
    AuditLogPage,
    DetectionStatusOut,
    HealthOut,
    OverviewOut,
)

router = APIRouter(tags=["dashboard"])


@router.get("/health")
def get_health() -> HealthOut:
    raise NotImplementedYet


@router.get("/overview", responses=error_responses(401, 403, 429))
def get_overview(
    user: Annotated[CurrentUser, Depends(require(Permission.OVERVIEW_READ))],
) -> OverviewOut:
    raise NotImplementedYet


@router.get("/detection/status", responses=error_responses(401, 403, 429))
def get_detection_status(
    user: Annotated[CurrentUser, Depends(require(Permission.DETECTION_READ))],
) -> DetectionStatusOut:
    raise NotImplementedYet


@router.get("/audit-log", responses=error_responses(401, 403, 422, 429))
def list_audit_log(
    filters: Annotated[AuditLogFilters, Query()],
    user: Annotated[CurrentUser, Depends(require(Permission.AUDIT_READ))],
) -> AuditLogPage:
    """Newest first."""
    raise NotImplementedYet
