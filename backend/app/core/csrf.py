"""Cross-site request forgery checks for every unsafe user route, login included.

`SameSite=Strict` is not enough alone: a page on another localhost port is the same site, so the
browser still sends the cookie. Agent routes are exempt because they never read cookies.
"""

import structlog
from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import get_settings
from app.core.errors import error_response

CSRF_HEADER = "X-ThreatLens-CSRF"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
AGENT_PREFIX = "/api/v1/agent/"

log = structlog.get_logger()


def csrf_failure(request: Request) -> str | None:
    """Return why the request is refused, or None. Never compare `Origin` with `Host`."""
    if request.headers.get(CSRF_HEADER) != "1":
        return "missing_header"
    if request.headers.get("Origin") not in get_settings().allowed_origins:
        return "origin_not_allowed"
    if request.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
        return "cross_site"
    return None


class CsrfMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope["method"] in SAFE_METHODS
            or scope["path"].startswith(AGENT_PREFIX)
        ):
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        reason = csrf_failure(request)
        if reason is None:
            await self.app(scope, receive, send)
            return
        log.warning("csrf_rejected", reason=reason)
        response = error_response(
            request, 403, "csrf_failed", "The request did not come from the ThreatLens app", []
        )
        await response(scope, receive, send)
