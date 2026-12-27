from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.db import DbSession
from app.core.errors import error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.dashboard import service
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
    # Public, so it says only that the process answers, and nothing about the database or queue.
    return HealthOut(status="ok")


@router.get("/overview", responses=error_responses(401, 403, 429))
def get_overview(
    user: Annotated[CurrentUser, Depends(require(Permission.OVERVIEW_READ))], db: DbSession
) -> OverviewOut:
    return service.get_overview(db, user)


@router.get("/detection/status", responses=error_responses(401, 403, 429))
def get_detection_status(
    user: Annotated[CurrentUser, Depends(require(Permission.DETECTION_READ))], db: DbSession
) -> DetectionStatusOut:
    return service.get_detection_status(db)


@router.get("/audit-log", responses=error_responses(401, 403, 422, 429))
def list_audit_log(
    filters: Annotated[AuditLogFilters, Query()],
    user: Annotated[CurrentUser, Depends(require(Permission.AUDIT_READ))],
    db: DbSession,
) -> AuditLogPage:
    """Newest first."""
    return service.list_audit_log(db, filters)
