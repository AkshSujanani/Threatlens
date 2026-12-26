"""Authorization. Frozen after Phase 0.

Every route either depends on `require(...)` or `require_agent`, or is listed in PUBLIC_ROUTES.
tests/test_route_permissions.py fails for any route that does neither.

A permission says what a role may do, not to which rows. The `user` role sees only its own
devices, and that must be a filter in the SQL query: another user's row is a 404, not a 403.
"""

from enum import StrEnum
from typing import Annotated

from fastapi import Depends

from app.contracts.enums import Role
from app.core.errors import ApiError
from app.core.security import CurrentAgent, CurrentUser, current_agent, current_user


class Permission(StrEnum):
    SESSION_USE = "session:use"
    OVERVIEW_READ = "overview:read"
    DETECTION_READ = "detection:read"
    DEVICE_READ = "device:read"
    DEVICE_UPDATE = "device:update"
    DEVICE_ASSIGN_OWNER = "device:assign_owner"  # checked inside PATCH /devices/{device_id}
    DEVICE_ENROL = "device:enrol"
    DEVICE_REVOKE = "device:revoke"
    EVENT_READ = "event:read"  # raw events, also inside alert detail
    ALERT_READ = "alert:read"
    ALERT_WRITE = "alert:write"
    INCIDENT_READ = "incident:read"
    INCIDENT_WRITE = "incident:write"
    AUDIT_READ = "audit:read"


_USER = frozenset(
    {
        Permission.SESSION_USE,
        Permission.OVERVIEW_READ,
        Permission.DETECTION_READ,
        Permission.DEVICE_READ,
        Permission.ALERT_READ,
        Permission.INCIDENT_READ,
    }
)
_ANALYST = _USER | {
    Permission.DEVICE_UPDATE,
    Permission.EVENT_READ,
    Permission.ALERT_WRITE,
    Permission.INCIDENT_WRITE,
}
_ADMINISTRATOR = _ANALYST | {
    Permission.DEVICE_ASSIGN_OWNER,
    Permission.DEVICE_ENROL,
    Permission.DEVICE_REVOKE,
    Permission.AUDIT_READ,
}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.USER: _USER,
    Role.ANALYST: _ANALYST,
    Role.ADMINISTRATOR: _ADMINISTRATOR,
}

PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/api/v1/auth/login"),
        ("GET", "/api/v1/health"),
        ("POST", "/api/v1/agent/enrol"),
    }
)


def has_permission(user: CurrentUser, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[user.role]


class PermissionDependency:
    """Callable dependency. It is a class so that the route test can find it and read it."""

    def __init__(self, permission: Permission) -> None:
        self.permission = permission

    def __call__(self, user: Annotated[CurrentUser, Depends(current_user)]) -> CurrentUser:
        if not has_permission(user, self.permission):
            raise ApiError(403, "forbidden", "You do not have permission to do this")
        return user


def require(permission: Permission) -> PermissionDependency:
    """Use as `user: Annotated[CurrentUser, Depends(require(Permission.X))]`."""
    return PermissionDependency(permission)


def require_agent(agent: Annotated[CurrentAgent, Depends(current_agent)]) -> CurrentAgent:
    """Use on every agent route except enrolment."""
    return agent
