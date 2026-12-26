"""Every route declares who may call it, or is on the short public list."""

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from fastapi import Depends, FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, iter_route_contexts

from app.contracts.enums import Role
from app.core.permissions import (
    PUBLIC_ROUTES,
    ROLE_PERMISSIONS,
    Permission,
    PermissionDependency,
    require,
    require_agent,
)
from app.main import app

P = Permission
AGENT = "agent"
PUBLIC = "public"

# The whole v0.1 API. Adding, removing or re-permissioning a route must change this table.
EXPECTED: dict[tuple[str, str], Permission | str] = {
    ("POST", "/api/v1/auth/login"): PUBLIC,
    ("GET", "/api/v1/auth/me"): P.SESSION_USE,
    ("POST", "/api/v1/auth/logout"): P.SESSION_USE,
    ("GET", "/api/v1/health"): PUBLIC,
    ("GET", "/api/v1/overview"): P.OVERVIEW_READ,
    ("GET", "/api/v1/detection/status"): P.DETECTION_READ,
    ("GET", "/api/v1/audit-log"): P.AUDIT_READ,
    ("GET", "/api/v1/devices"): P.DEVICE_READ,
    ("GET", "/api/v1/devices/{device_id}"): P.DEVICE_READ,
    ("PATCH", "/api/v1/devices/{device_id}"): P.DEVICE_UPDATE,
    ("POST", "/api/v1/devices/enrolment-tokens"): P.DEVICE_ENROL,
    ("POST", "/api/v1/devices/{device_id}/revoke"): P.DEVICE_REVOKE,
    ("GET", "/api/v1/events"): P.EVENT_READ,
    ("GET", "/api/v1/alerts"): P.ALERT_READ,
    ("GET", "/api/v1/alerts/{alert_id}"): P.ALERT_READ,
    ("PATCH", "/api/v1/alerts/{alert_id}"): P.ALERT_WRITE,
    ("GET", "/api/v1/incidents"): P.INCIDENT_READ,
    ("GET", "/api/v1/incidents/{incident_id}"): P.INCIDENT_READ,
    ("POST", "/api/v1/incidents"): P.INCIDENT_WRITE,
    ("PATCH", "/api/v1/incidents/{incident_id}"): P.INCIDENT_WRITE,
    ("POST", "/api/v1/incidents/{incident_id}/notes"): P.INCIDENT_WRITE,
    ("POST", "/api/v1/agent/enrol"): PUBLIC,
    ("POST", "/api/v1/agent/events"): AGENT,
    ("POST", "/api/v1/agent/heartbeat"): AGENT,
}


@dataclass(frozen=True)
class RouteAccess:
    method: str
    path: str
    name: str
    permissions: frozenset[Permission]
    agent: bool


def dependency_calls(dependant: Dependant) -> Iterator[object]:
    for child in dependant.dependencies:
        yield child.call
        yield from dependency_calls(child)


def route_access(target: FastAPI) -> list[RouteAccess]:
    found = []
    for context in iter_route_contexts(target.routes):
        route = context.original_route
        # Mounts, static files, docs pages and websockets would bypass this gate.
        assert isinstance(route, APIRoute), f"unexpected route type: {route!r}"
        assert context.path is not None
        assert context.dependant is not None
        calls = list(dependency_calls(context.dependant))
        permissions = frozenset(c.permission for c in calls if isinstance(c, PermissionDependency))
        for method in context.methods or set():
            found.append(
                RouteAccess(
                    method, context.path, route.name, permissions, agent=require_agent in calls
                )
            )
    return found


def undeclared(target: FastAPI) -> set[tuple[str, str]]:
    return {
        (r.method, r.path)
        for r in route_access(target)
        if not r.permissions and not r.agent and (r.method, r.path) not in PUBLIC_ROUTES
    }


def test_every_route_declares_access_or_is_public() -> None:
    assert len(route_access(app)) == len(EXPECTED)
    assert undeclared(app) == set()


def test_routes_and_permissions_match_the_contract() -> None:
    actual: dict[tuple[str, str], Permission | str] = {}
    for route in route_access(app):
        key = (route.method, route.path)
        assert key not in actual, f"duplicate route {key}"
        assert len(route.permissions) + route.agent <= 1, f"mixed access rules on {key}"
        if route.agent:
            actual[key] = AGENT
        else:
            actual[key] = next(iter(route.permissions), PUBLIC)
    assert actual == EXPECTED


def test_public_routes_are_exactly_the_agreed_three() -> None:
    public = {(r.method, r.path) for r in route_access(app) if not r.permissions and not r.agent}
    assert public == PUBLIC_ROUTES
    assert len(PUBLIC_ROUTES) == 3


def test_agent_routes_never_accept_user_sessions() -> None:
    for route in route_access(app):
        under_agent = route.path.startswith("/api/v1/agent/")
        assert not (under_agent and route.permissions), route
        assert under_agent or not route.agent, route


def test_route_names_are_unique() -> None:
    names = [route.name for route in route_access(app)]
    assert len(names) == len(set(names))


def test_the_gate_catches_a_route_without_a_permission() -> None:
    bad = FastAPI(openapi_url=None)

    @bad.get("/open")
    def open_route() -> None: ...

    @bad.get("/closed", dependencies=[Depends(require(Permission.ALERT_READ))])
    def closed_route() -> None: ...

    assert undeclared(bad) == {("GET", "/open")}


ANALYST_ONLY = {P.DEVICE_UPDATE, P.EVENT_READ, P.ALERT_WRITE, P.INCIDENT_WRITE}
ADMINISTRATOR_ONLY = {P.DEVICE_ASSIGN_OWNER, P.DEVICE_ENROL, P.DEVICE_REVOKE, P.AUDIT_READ}


@pytest.mark.parametrize(
    ("role", "denied"),
    [
        (Role.USER, ANALYST_ONLY | ADMINISTRATOR_ONLY),
        (Role.ANALYST, ADMINISTRATOR_ONLY),
        (Role.ADMINISTRATOR, set()),
    ],
)
def test_role_permissions(role: Role, denied: set[Permission]) -> None:
    assert set(ROLE_PERMISSIONS) == set(Role)
    assert set(Permission) - ROLE_PERMISSIONS[role] == denied
