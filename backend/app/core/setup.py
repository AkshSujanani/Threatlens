"""App-wide wiring. main.py is frozen, so new middleware and startup checks go here."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import override

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp

from app.contracts.pipeline import AuditTarget
from app.core.audit import DENIED, request_actor, write_audit_separately
from app.core.config import get_settings
from app.core.csrf import CsrfMiddleware
from app.core.db import get_engine
from app.core.errors import (
    ApiError,
    ErrorEnvelopeMiddleware,
    add_error_handlers,
    handle_http_error,
)
from app.core.logging import RequestLogMiddleware, configure_logging
from app.core.security import dummy_password_hash

log = structlog.get_logger()


class ThreatLensApi(FastAPI):
    @override
    def build_middleware_stack(self) -> ASGIApp:
        # `add_middleware` would place these inside FastAPI's body limiter, which is too deep.
        return ErrorEnvelopeMiddleware(RequestLogMiddleware(super().build_middleware_stack()))


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Refuse to start with bad settings, for example a JWT secret under 32 bytes."""
    configure_logging(get_settings().log_level)
    dummy_password_hash()  # so that the first unknown user does not take twice as long
    yield
    if get_engine.cache_info().currsize:
        get_engine().dispose()


def _handle_api_error(request: Request, exc: Exception) -> JSONResponse:
    """Audit a signed-in user who tried something their role does not allow."""
    user_id = getattr(request.state, "user_id", None)
    if isinstance(exc, ApiError) and exc.code == "forbidden" and user_id is not None:
        try:
            write_audit_separately(
                request_actor(request, "user", user_id),
                "access.denied",
                AuditTarget(type="route", id=f"{request.method} {request.url.path}"),
                DENIED,
                {},
            )
        except Exception:
            log.exception("audit_write_failed")  # the answer is still 403
    return handle_http_error(request, exc)


def configure_app(app: ThreatLensApi) -> None:
    """Never add CORS middleware (R38)."""
    app.add_middleware(CsrfMiddleware)
    add_error_handlers(app)
    app.add_exception_handler(ApiError, _handle_api_error)
