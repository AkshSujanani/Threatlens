"""In-memory rate limits. Counts are per process, so run exactly one API process."""

import math
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address

from fastapi import Request
from limits import RateLimitItem, RateLimitItemPerMinute
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter

from app.core.errors import ApiError

_limiter = MovingWindowRateLimiter(MemoryStorage())
# MemoryStorage has a small race between its expiry thread and concurrent hits on one key.
_lock = threading.Lock()


@dataclass(frozen=True, slots=True)
class RateLimit:
    item: RateLimitItem

    def hit(self, key: str) -> None:
        """Count one request, or raise 429 with `Retry-After`. A refused request is not counted."""
        with _lock:
            if _limiter.hit(self.item, key):
                return
            reset_time = _limiter.get_window_stats(self.item, key).reset_time
        retry_after = max(1, math.ceil(reset_time - time.time()))
        raise ApiError(
            429,
            "rate_limited",
            "Too many requests. Try again later",
            headers={"Retry-After": str(retry_after)},
        )


LOGIN = RateLimit(RateLimitItemPerMinute(10, namespace="login"))  # per client address
ENROLMENT = RateLimit(RateLimitItemPerMinute(5, namespace="enrolment"))  # per client address
AGENT = RateLimit(RateLimitItemPerMinute(120, namespace="agent"))  # per credential and route
DASHBOARD = RateLimit(RateLimitItemPerMinute(300, namespace="dashboard"))  # per user


def reset_rate_limits() -> None:
    """For tests."""
    with _lock:
        _limiter.storage.reset()


def client_ip(request: Request) -> IPv4Address | IPv6Address | None:
    """The peer address. Uvicorn replaces it with X-Forwarded-For only for a trusted proxy."""
    try:
        return ip_address(request.client.host) if request.client else None
    except ValueError:
        return None


def _client_key(request: Request) -> str:
    ip = client_ip(request)
    if isinstance(ip, IPv6Address):
        # One IPv6 customer usually controls a whole /64.
        return str(IPv6Network((ip, 64), strict=False))
    return str(ip)


def limit_login(request: Request) -> None:
    LOGIN.hit(_client_key(request))


def limit_enrolment(request: Request) -> None:
    ENROLMENT.hit(_client_key(request))
