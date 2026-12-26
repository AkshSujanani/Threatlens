"""Device management for the dashboard, plus the agent's enrolment and heartbeat."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require, require_agent
from app.core.security import CurrentAgent, CurrentUser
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
def list_devices(filters: Annotated[DeviceFilters, Query()], user: Reader) -> DevicePage:
    raise NotImplementedYet


@router.post(
    "/enrolment-tokens", status_code=201, responses=error_responses(401, 403, 413, 422, 429)
)
def create_enrolment_token(body: EnrolmentTokenCreate, user: Enroller) -> EnrolmentTokenCreated:
    raise NotImplementedYet


@router.get("/{device_id}", responses=error_responses(401, 403, 404, 422, 429))
def get_device(device_id: UUID, user: Reader) -> DeviceDetail:
    raise NotImplementedYet


@router.patch("/{device_id}", responses=error_responses(401, 403, 404, 413, 422, 429))
def update_device(device_id: UUID, body: DeviceUpdate, user: Editor) -> DeviceDetail:
    """Changing the owner also needs `device:assign_owner`."""
    raise NotImplementedYet


@router.post("/{device_id}/revoke", responses=error_responses(401, 403, 404, 422, 429))
def revoke_device(device_id: UUID, user: Revoker) -> DeviceDetail:
    raise NotImplementedYet


@agent_router.post("/enrol", responses=error_responses(401, 413, 422, 429))
def enrol_agent(body: EnrolRequest) -> EnrolResponse:
    """Exchange a one-time token for a credential. Every failure is the same 401."""
    raise NotImplementedYet


@agent_router.post("/heartbeat", status_code=204, responses=error_responses(401, 413, 422, 429))
def send_heartbeat(body: HeartbeatRequest, agent: Agent) -> None:
    raise NotImplementedYet
