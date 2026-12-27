"""Shape of the frozen HTTP contract: access, errors, body limits and generated-client rules.

These tests need no database. tests/core/test_route_matrix.py sends REQUESTS to the real one.
"""

from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr

from app.contracts.enums import Role
from app.contracts.ingest import MAX_BATCH_BODY_BYTES
from app.core.config import get_settings
from app.core.csrf import CSRF_HEADER
from app.core.permissions import PUBLIC_ROUTES
from app.core.security import CurrentUser, current_user
from app.core.setup import ThreatLensApi, configure_app
from app.main import DEFAULT_MAX_BODY_SIZE, app, create_app

ID = "0198f3a0-0000-7000-8000-000000000001"
NOW = "2026-12-26T10:00:00Z"
AUTHORED = {"hostname": "h", "os_version": "1", "agent_version": "1", "consent_version": "1"}
HEARTBEAT = {
    "agent_version": "0.1.0",
    "sent_at": NOW,
    "utc_offset_minutes": 330,
    "queue_depth": 0,
    "oldest_queued_seconds": 0,
    "dropped_count": 0,
    "rejected_count": 0,
    "command_line_mode": "none",
    "collectors": [{"name": "Security", "health": "ok"}],
}
BATCH = {"schema_version": "1.0", "batch_id": ID, "sent_at": NOW, "events": [{"any": "thing"}]}

REQUESTS: list[tuple[str, str, Any]] = [
    ("POST", "/auth/login", {"email": "a@example.com", "password": "x" * 15}),
    ("GET", "/auth/me", None),
    ("POST", "/auth/logout", None),
    ("GET", "/health", None),
    ("GET", "/overview", None),
    ("GET", "/detection/status", None),
    ("GET", "/audit-log?limit=100", None),
    ("GET", "/devices?kind=simulator", None),
    ("GET", f"/devices/{ID}", None),
    ("PATCH", f"/devices/{ID}", {"criticality": "high", "confirmed_controls": ["mfa"]}),
    ("POST", "/devices/enrolment-tokens", {"kind": "endpoint"}),
    ("POST", f"/devices/{ID}/revoke", None),
    ("GET", f"/events?category=process&occurred_from={NOW}", None),
    ("GET", "/alerts?status=open&severity=high&risk_level=HIGH", None),
    ("GET", f"/alerts/{ID}", None),
    ("PATCH", f"/alerts/{ID}", {"status": "closed", "verdict": "true_positive"}),
    ("GET", "/incidents?state=new", None),
    ("GET", f"/incidents/{ID}", None),
    ("POST", "/incidents", {"alert_ids": [ID]}),
    ("PATCH", f"/incidents/{ID}", {"version": 1, "state": "investigating"}),
    ("POST", f"/incidents/{ID}/notes", {"note": "Looked at it"}),
    ("POST", "/agent/enrol", {"token": "tle_x", **AUTHORED}),
    ("POST", "/agent/events", BATCH),
    ("POST", "/agent/heartbeat", HEARTBEAT),
]


ORIGIN = "https://threatlens.test"
CSRF_HEADERS = {CSRF_HEADER: "1", "Origin": ORIGIN}


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("JWT_SECRET", "test-only " * 4)
    monkeypatch.setenv("ALLOWED_ORIGINS", ORIGIN)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app, headers=CSRF_HEADERS, raise_server_exceptions=False)


def assert_error(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    assert set(body) == {"detail", "code", "request_id", "errors"}
    assert body["code"] == code
    assert response.headers["x-request-id"] == str(UUID(body["request_id"]))
    return body


@pytest.mark.parametrize(("method", "path", "body"), REQUESTS)
def test_routes_that_are_not_public_need_credentials(
    client: TestClient, method: str, path: str, body: Any
) -> None:
    if (method, f"/api/v1{path}") in PUBLIC_ROUTES:
        return
    response = client.request(method, f"/api/v1{path}", json=body)
    code = "invalid_credential" if path.startswith("/agent/") else "not_authenticated"
    assert_error(response, 401, code)


def test_every_operation_has_a_request() -> None:
    operations = sum(len(methods) for methods in app.openapi()["paths"].values())
    assert operations == len(REQUESTS)


@pytest.fixture
def signed_in() -> TestClient:
    """An administrator on a private app instance, so requests reach body validation."""
    local = create_app()
    local.dependency_overrides[current_user] = lambda: CurrentUser(
        id=uuid4(), email="admin@example.com", role=Role.ADMINISTRATOR, session_id=uuid4()
    )
    return TestClient(local, headers=CSRF_HEADERS)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", f"/alerts/{ID}", {"status": "closed"}),
        ("PATCH", f"/alerts/{ID}", {"status": "open", "verdict": "true_positive"}),
        ("PATCH", f"/devices/{ID}", {}),
        ("PATCH", f"/devices/{ID}", {"criticality": None}),
        ("PATCH", f"/devices/{ID}", {"confirmed_controls": ["mfa", "mfa"]}),
        ("PATCH", f"/incidents/{ID}", {"state": "resolved"}),
        ("PATCH", f"/incidents/{ID}", {"version": 1}),
        ("POST", "/incidents", {"alert_ids": []}),
        ("GET", "/alerts?limit=101", None),
        ("GET", "/alerts?unknown=1", None),
        ("GET", f"/events?occurred_from={NOW}&occurred_to={NOW}", None),
    ],
)
def test_bad_input_is_a_422(signed_in: TestClient, method: str, path: str, body: Any) -> None:
    error = assert_error(
        signed_in.request(method, f"/api/v1{path}", json=body), 422, "validation_error"
    )
    assert error["errors"]


def test_role_without_the_permission_gets_403() -> None:
    local = create_app()
    local.dependency_overrides[current_user] = lambda: CurrentUser(
        id=uuid4(), email="user@example.com", role=Role.USER, session_id=uuid4()
    )
    assert_error(TestClient(local).get("/api/v1/audit-log"), 403, "forbidden")


def test_validation_errors_never_repeat_the_input(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "a@example.com", "password": "s3cret" * 40, "extra": "s3cret"},
    )
    assert_error(response, 422, "validation_error")
    assert "s3cret" not in response.text


def test_body_limits(client: TestClient) -> None:
    def post(path: str, size: int) -> Any:
        return client.post(f"/api/v1{path}", content=b" " * size)

    assert DEFAULT_MAX_BODY_SIZE == 65_536
    assert MAX_BATCH_BODY_BYTES == 1_048_576
    assert_error(post("/auth/login", DEFAULT_MAX_BODY_SIZE + 1), 413, "content_too_large")
    # The event route takes a body the other routes refuse.
    assert post("/agent/events", DEFAULT_MAX_BODY_SIZE + 1).status_code != 413
    assert_error(post("/agent/events", MAX_BATCH_BODY_BYTES + 1), 413, "content_too_large")

    # Without Content-Length the limit still applies while the body streams in.
    chunks = (b" " * 8192 for _ in range(9))
    streamed = client.post("/api/v1/auth/login", content=chunks)
    assert_error(streamed, 413, "content_too_large")


def test_unknown_path_uses_the_error_shape(client: TestClient) -> None:
    assert_error(client.get("/api/v1/nope"), 404, "not_found")
    assert_error(client.get("/docs"), 404, "not_found")
    assert_error(client.get("/api/v1/auth/login"), 405, "method_not_allowed")


def test_unexpected_error_hides_the_cause() -> None:
    broken = ThreatLensApi()
    configure_app(broken)

    @broken.get("/boom")
    def boom() -> None:
        raise RuntimeError("database password is hunter2")

    response = TestClient(broken, raise_server_exceptions=False).get("/boom")
    assert_error(response, 500, "internal_error")
    assert "hunter2" not in response.text


def test_no_cors_headers(client: TestClient) -> None:
    origin = {"Origin": "https://evil.example"}
    preflight = {**origin, "Access-Control-Request-Method": "POST"}
    responses = [
        client.get("/api/v1/health", headers=origin),
        client.options("/api/v1/auth/login", headers=preflight),
    ]
    for response in responses:
        assert not [name for name in response.headers if name.startswith("access-control-")]


def referenced(schema: Any) -> set[str]:
    if isinstance(schema, dict):
        found = {schema["$ref"].rsplit("/", 1)[1]} if "$ref" in schema else set()
        return found.union(*(referenced(value) for value in schema.values()))
    if isinstance(schema, list):
        return set().union(*(referenced(value) for value in schema))
    return set()


def test_response_fields_are_all_required() -> None:
    """An optional response field becomes `field?:` in the generated TypeScript."""
    spec = app.openapi()
    schemas = spec["components"]["schemas"]
    pending = {
        name
        for methods in spec["paths"].values()
        for operation in methods.values()
        for name in referenced(operation["responses"])
    }
    checked: set[str] = set()
    while pending:
        name = pending.pop()
        checked.add(name)
        schema = schemas[name]
        assert set(schema.get("required", [])) == set(schema.get("properties", {})), name
        pending |= referenced(schema) - checked
    assert {"AlertDetail", "ErrorResponse", "EventBatchResult"} <= checked


def test_secrets_are_hidden_when_a_request_is_logged() -> None:
    from app.modules.auth.schemas import LoginRequest
    from app.modules.devices.schemas import EnrolRequest

    login = LoginRequest(email="a@example.com", password=SecretStr("hunter2"))
    enrol = EnrolRequest(token=SecretStr("tle_hunter2"), **AUTHORED)
    models: list[BaseModel] = [login, enrol]
    assert not [model for model in models if "hunter2" in repr(model)]


def test_export_is_deterministic() -> None:
    assert create_app().openapi() == create_app().openapi()
