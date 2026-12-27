import pytest
from fastapi import Request

from app.core import rate_limit
from app.core.errors import ApiError
from app.core.rate_limit import LOGIN, client_ip, limit_login, reset_rate_limits
from tests.core.support import API, Person, assert_error


def request_from(host: str) -> Request:
    return Request({"type": "http", "client": (host, 1), "headers": []})


def test_retry_after_and_separate_keys() -> None:
    for _ in range(10):
        LOGIN.hit("a")
    with pytest.raises(ApiError) as error:
        LOGIN.hit("a")
    assert error.value.status_code == 429
    assert error.value.headers is not None
    assert 1 <= int(error.value.headers["Retry-After"]) <= 60
    LOGIN.hit("b")


def test_an_ipv6_client_cannot_rotate_inside_its_64() -> None:
    for index in range(10):
        limit_login(request_from(f"2001:db8:1:1::{index:x}"))
    with pytest.raises(ApiError):
        limit_login(request_from("2001:db8:1:1:ffff::1"))
    limit_login(request_from("2001:db8:1:2::1"))


def test_client_ip_ignores_names() -> None:
    assert str(client_ip(request_from("192.0.2.1"))) == "192.0.2.1"
    assert client_ip(request_from("testclient")) is None


def test_the_agreed_limits() -> None:
    limits = {
        name: getattr(rate_limit, name).item.amount
        for name in ("LOGIN", "ENROLMENT", "AGENT", "DASHBOARD")
    }
    assert limits == {"LOGIN": 10, "ENROLMENT": 5, "AGENT": 120, "DASHBOARD": 300}


def test_dashboard_limit_is_per_user(analyst: Person, user: Person) -> None:
    reset_rate_limits()
    statuses = [analyst.client.get(f"{API}/auth/me").status_code for _ in range(301)]
    assert statuses == [200] * 300 + [429]
    response = analyst.client.get(f"{API}/auth/me")
    assert_error(response, 429, "rate_limited")
    assert int(response.headers["retry-after"]) >= 1
    assert user.client.get(f"{API}/auth/me").status_code == 200
