import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.core.support import API, CSRF_HEADERS, ORIGIN, Person, assert_error

LOGIN = {"email": "a@example.com", "password": "whatever it takes"}


def client_with(**changes: str | None) -> TestClient:
    headers = {
        name: value for name, value in {**CSRF_HEADERS, **changes}.items() if value is not None
    }
    return TestClient(app, base_url="https://testserver", headers=headers)


BAD_HEADERS: list[dict[str, str | None]] = [
    {"X-ThreatLens-CSRF": None},
    {"X-ThreatLens-CSRF": "true"},
    {"Origin": None},
    {"Origin": "null"},
    {"Origin": "https://evil.example"},
    {"Origin": f"{ORIGIN}.evil.example"},
    {"Origin": "https://testserver"},  # equal to Host, which must not be enough
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},  # another port on localhost
    {"Sec-Fetch-Site": "none"},
]


@pytest.mark.parametrize("changes", BAD_HEADERS)
def test_login_is_refused(changes: dict[str, str | None]) -> None:
    response = client_with(**changes).post(f"{API}/auth/login", json=LOGIN)
    assert_error(response, 403, "csrf_failed")
    assert "x-request-id" in response.headers


@pytest.mark.parametrize("changes", BAD_HEADERS)
def test_signed_in_changes_are_refused(changes: dict[str, str | None], analyst: Person) -> None:
    client = client_with(**changes)
    client.cookies = analyst.client.cookies
    assert_error(client.post(f"{API}/auth/logout"), 403, "csrf_failed")
    # Nothing happened, and reading needs no CSRF headers.
    assert client.get(f"{API}/auth/me").status_code == 200


def test_sec_fetch_site_is_optional() -> None:
    client = client_with(**{"Sec-Fetch-Site": None})
    assert_error(client.post(f"{API}/auth/login", json=LOGIN), 401, "invalid_login")


def test_agent_routes_need_no_csrf_headers() -> None:
    client = TestClient(app, base_url="https://testserver")
    body = {"token": "x", "hostname": "h", "os_version": "1", "agent_version": "1"}
    response = client.post(f"{API}/agent/enrol", json={**body, "consent_version": "1"})
    assert_error(response, 401, "enrolment_failed")


@pytest.mark.parametrize("path", ["/agent/../auth/logout", "/agent/..%2fauth/logout", "/agent//"])
def test_the_agent_exemption_cannot_reach_a_user_route(path: str) -> None:
    client = TestClient(app, base_url="https://testserver")
    assert client.post(f"{API}{path}").status_code in {403, 404}
