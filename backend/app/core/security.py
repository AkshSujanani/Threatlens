"""Who is calling. Phase 0 fixes the types and names; Phase 1 implements the two dependencies.

User routes accept only the session cookie and agent routes accept only the bearer credential.
"""

from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Security
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer

from app.contracts.enums import DeviceKind, Role
from app.core.errors import NotImplementedYet

SESSION_COOKIE = "__Host-Http-tl_session"

session_cookie = APIKeyCookie(name=SESSION_COOKIE, scheme_name="SessionCookie", auto_error=False)
agent_bearer = HTTPBearer(scheme_name="AgentCredential", auto_error=False)


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """A signed-in user. `role` is read from the database on every request, never from the JWT."""

    id: UUID
    email: str
    role: Role
    session_id: UUID


@dataclass(frozen=True, slots=True)
class CurrentAgent:
    """The device behind an agent credential."""

    device_id: UUID
    credential_id: UUID
    kind: DeviceKind


def current_user(token: Annotated[str | None, Security(session_cookie)]) -> CurrentUser:
    """Return the user behind a live session, or raise 401."""
    raise NotImplementedYet


def current_agent(
    credential: Annotated[HTTPAuthorizationCredentials | None, Security(agent_bearer)],
) -> CurrentAgent:
    """Return the device behind an unrevoked `tld_` credential, or raise 401."""
    raise NotImplementedYet
