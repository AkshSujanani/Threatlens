"""Device management for the dashboard, plus the agent's enrolment and heartbeat."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.core.audit import request_actor
from app.core.db import DbSession
from app.core.errors import error_responses
from app.core.permissions import Permission, require, require_agent
from app.core.rate_limit import limit_enrolment
from app.core.security import CurrentAgent, CurrentUser
from app.modules.devices import service
from app.modules.devices.schemas import (
    DeviceDetail,
    DeviceFilters,
    DevicePage,
    DeviceUpdate,
    EnrolmentTokenCreate,
    EnrolmentTokenCreated,
    EnrolRequest,
    EnrolResponse,
    HeartbeatRequest,
)

router = APIRouter(prefix="/devices", tags=["devices"])
agent_router = APIRouter(prefix="/agent", tags=["agent"])

Reader = Annotated[CurrentUser, Depends(require(Permission.DEVICE_READ))]
Editor = Annotated[CurrentUser, Depends(require(Permission.DEVICE_UPDATE))]
Enroller = Annotated[CurrentUser, Depends(require(Permission.DEVICE_ENROL))]
Revoker = Annotated[CurrentUser, Depends(require(Permission.DEVICE_REVOKE))]
Agent = Annotated[CurrentAgent, Depends(require_agent)]


@router.get("", responses=error_responses(401, 403, 422, 429))
def list_devices(
    filters: Annotated[DeviceFilters, Query()], user: Reader, db: DbSession
) -> DevicePage:
    return service.list_devices(db, user, filters)


@router.post(
    "/enrolment-tokens", status_code=201, responses=error_responses(401, 403, 413, 422, 429)
)
def create_enrolment_token(
    body: EnrolmentTokenCreate, user: Enroller, request: Request, db: DbSession
) -> EnrolmentTokenCreated:
    return service.create_enrolment_token(db, request_actor(request, "user", user.id), user, body)


@router.get("/{device_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_device(device_id: UUID, user: Reader, db: DbSession) -> DeviceDetail:
    return service.get_device(db, user, device_id)


@router.patch("/{device_id}", responses=error_responses(401, 403, 404, 413, 422, 429))
def update_device(
    device_id: UUID, body: DeviceUpdate, user: Editor, request: Request, db: DbSession
) -> DeviceDetail:
    """Changing the owner also needs `device:assign_owner`."""
    actor = request_actor(request, "user", user.id)
    return service.update_device(db, actor, user, device_id, body)


@router.post("/{device_id}/revoke", responses=error_responses(401, 403, 404, 422, 429))
def revoke_device(device_id: UUID, user: Revoker, request: Request, db: DbSession) -> DeviceDetail:
    return service.revoke_device(db, request_actor(request, "user", user.id), user, device_id)


@agent_router.post(
    "/enrol",
    dependencies=[Depends(limit_enrolment)],
    responses=error_responses(401, 413, 422, 429),
)
def enrol_agent(body: EnrolRequest, request: Request, db: DbSession) -> EnrolResponse:
    """Exchange a one-time token for a credential. Every failure is the same 401."""
    return service.enrol(db, request_actor(request, "anonymous"), body)


@agent_router.post("/heartbeat", status_code=204, responses=error_responses(401, 413, 422, 429))
def send_heartbeat(body: HeartbeatRequest, agent: Agent, db: DbSession) -> None:
    service.record_heartbeat(db, agent, body)
