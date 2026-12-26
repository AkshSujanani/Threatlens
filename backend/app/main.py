"""Creates the API and includes every router. Frozen after Phase 0.

App-wide behaviour belongs in core/setup.py. There is no CORS middleware on purpose: the browser
only ever calls the API from its own origin (R38). The interactive docs are off because they
would add public routes; the schema is committed as shared/openapi.json.
"""

from fastapi import APIRouter
from fastapi.routing import APIRoute

from app.core.errors import error_responses
from app.core.setup import ThreatLensApi, configure_app, lifespan
from app.modules.alerts.router import router as alerts_router
from app.modules.auth.router import router as auth_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.devices.router import agent_router
from app.modules.devices.router import router as devices_router
from app.modules.events.router import router as events_router
from app.modules.incidents.router import router as incidents_router
from app.modules.ingest.router import router as ingest_router

DEFAULT_MAX_BODY_SIZE = 65_536


def operation_id(route: APIRoute) -> str:
    """Route names are unique, so they give short client names such as `useListAlerts`."""
    return route.name


def create_app() -> ThreatLensApi:
    app = ThreatLensApi(
        title="ThreatLens API",
        version="0.1.0",
        openapi_url=None,
        lifespan=lifespan,
        generate_unique_id_function=operation_id,
        max_body_size=DEFAULT_MAX_BODY_SIZE,
        responses=error_responses(500),
    )
    configure_app(app)

    api = APIRouter(prefix="/api/v1")
    api.include_router(auth_router)
    api.include_router(dashboard_router)
    api.include_router(devices_router)
    api.include_router(events_router)
    api.include_router(alerts_router)
    api.include_router(incidents_router)
    api.include_router(agent_router)
    api.include_router(ingest_router)
    app.include_router(api)
    return app


app = create_app()
