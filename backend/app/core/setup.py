"""App-wide wiring. main.py is frozen, so new middleware and startup checks go here."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import override

from fastapi import FastAPI
from starlette.types import ASGIApp

from app.core.db import get_engine
from app.core.errors import ErrorEnvelopeMiddleware, add_error_handlers


class ThreatLensApi(FastAPI):
    @override
    def build_middleware_stack(self) -> ASGIApp:
        # `add_middleware` would place this inside FastAPI's body limiter, which is too deep.
        return ErrorEnvelopeMiddleware(super().build_middleware_stack())


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Phase 1 validates settings here, for example the JWT secret length."""
    yield
    if get_engine.cache_info().currsize:
        get_engine().dispose()


def configure_app(app: ThreatLensApi) -> None:
    """Phase 1 adds the CSRF middleware and logging here. Never add CORS middleware (R38)."""
    add_error_handlers(app)
