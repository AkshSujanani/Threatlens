"""Tests for httpx2 sender: TLS, no gzip, URL rules, and HTTP status handling."""

import json
import ssl
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid7

import httpx2
import pytest

from threatlens_agent.models import Category, Event, Source, User
from threatlens_agent.outbox import Outbox
from threatlens_agent.sender import (
    REVOKED_RETRY_SECONDS,
    AgentSender,
    parse_retry_after,
    validate_server_url,
)


def _sample_event() -> Event:
    return Event(
        event_id=uuid7(),
        occurred_at=datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC),
        category=Category.AUTHENTICATION,
        action="logon",
        outcome="failure",
        source=Source(collector="eventlog", channel="Security", code="4625", record_id=1),
        target_user=User(name="alice"),
    )


def test_validate_server_url_enforces_https_except_loopback_dev_flag() -> None:
    assert validate_server_url("https://threatlens.example") == "https://threatlens.example"
    assert (
        validate_server_url("http://127.0.0.1:8000/", allow_loopback_http=True)
        == "http://127.0.0.1:8000"
    )
    with pytest.raises(ValueError):
        validate_server_url("http://127.0.0.1:8000", allow_loopback_http=False)
    with pytest.raises(ValueError):
        validate_server_url("http://evil.example:8000", allow_loopback_http=True)


def test_parse_retry_after_seconds_and_http_date() -> None:
    assert parse_retry_after("12") == 12.0
    assert parse_retry_after("9999") == 300.0
    future_date = "Sat, 26 Dec 2026 10:00:30 GMT"
    now_ts = datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC).timestamp()
    assert parse_retry_after(future_date, now=now_ts) == pytest.approx(30.0)


def test_200_deletes_accepted_duplicates_rejected_and_sends_no_gzip(tmp_path: Path) -> None:
    e1, e2, e3 = _sample_event(), _sample_event(), _sample_event()
    seen_headers: dict[str, str] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen_headers.update(dict(request.headers))
        return httpx2.Response(
            200,
            json={
                "accepted": [str(e1.event_id)],
                "duplicates": [str(e2.event_id)],
                "rejected": [
                    {"index": 2, "event_id": str(e3.event_id), "code": "invalid_event"},
                ],
            },
        )

    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret_with_underscore",
            transport=httpx2.MockTransport(handler),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([e1, e2, e3])
        res = sender.send_next_batch(outbox)
        assert res.outcome == "sent"
        assert res.accepted == 1
        assert res.duplicates == 1
        assert res.rejected == 1
        assert outbox.stats().queue_depth == 0
        assert outbox.stats().rejected_count == 1
        assert "content-encoding" not in {k.lower() for k in seen_headers}


def test_413_halves_batch_and_retries(tmp_path: Path) -> None:
    events = [_sample_event() for _ in range(4)]
    batch_sizes: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        batch_sizes.append(len(body["events"]))
        if len(body["events"]) > 2:
            return httpx2.Response(413)
        ids = [e["event_id"] for e in body["events"]]
        return httpx2.Response(200, json={"accepted": ids, "duplicates": [], "rejected": []})

    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(handler),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark(events)
        res = sender.send_next_batch(outbox)
        assert res.outcome == "sent"
        assert res.accepted == 4
        assert batch_sizes == [4, 2, 2]
        assert outbox.stats().queue_depth == 0


def test_413_single_event_drops_and_counts(tmp_path: Path) -> None:
    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(413)),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([_sample_event()])
        res = sender.send_next_batch(outbox)
        assert res.dropped == 1
        assert outbox.stats().queue_depth == 0
        assert outbox.stats().dropped_count == 1


@pytest.mark.parametrize("status", [429, 502, 503, 504])
def test_transient_errors_keep_queue_and_honor_retry_after(tmp_path: Path, status: int) -> None:
    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(
                lambda _r: httpx2.Response(status, headers={"Retry-After": "7"})
            ),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([_sample_event()])
        res = sender.send_next_batch(outbox)
        assert res.outcome == "retry"
        assert 7.0 <= res.wait_seconds <= 8.5
        assert outbox.stats().queue_depth == 1


@pytest.mark.parametrize("status", [401, 403])
def test_revoked_stops_keeps_queue_and_waits_15_min(tmp_path: Path, status: int) -> None:
    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(status)),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([_sample_event()])
        res = sender.send_next_batch(outbox)
        assert res.outcome == "revoked"
        assert res.wait_seconds == REVOKED_RETRY_SECONDS
        assert sender.is_revoked is True
        assert outbox.stats().queue_depth == 1


@pytest.mark.parametrize("status", [400, 415, 422])
def test_unprocessable_batch_is_quarantined(tmp_path: Path, status: int) -> None:
    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(status)),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([_sample_event()])
        res = sender.send_next_batch(outbox)
        assert res.outcome == "quarantined"
        assert outbox.stats().queue_depth == 0
        assert outbox.stats().quarantined_count == 1


def test_tls_error_keeps_queue_and_never_downgrades(tmp_path: Path) -> None:
    def fail_tls(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError(
            "SSL: CERTIFICATE_VERIFY_FAILED", request=request
        ) from ssl.SSLCertVerificationError("hostname mismatch")

    with (
        Outbox(tmp_path / "outbox.sqlite") as outbox,
        AgentSender(
            "https://tl.example",
            credential="tld_1_secret",
            transport=httpx2.MockTransport(fail_tls),
        ) as sender,
    ):
        outbox.enqueue_with_bookmark([_sample_event()])
        res = sender.send_next_batch(outbox)
        assert res.outcome == "tls_error"
        assert outbox.stats().queue_depth == 1
        assert sender.server_url.startswith("https://")
