"""HTTPX2 batch sender with strict TLS verification, no gzip, and resilient retry policy.

Rules enforced:
- No `--insecure` flag and never downgrade from HTTPS to HTTP.
- Plain HTTP is rejected unless the host is loopback AND `allow_loopback_http=True`.
- No `Content-Encoding: gzip` on `/api/v1/agent/events` (server rejects gzip with 415, R11).
- Batch caps: 500 events, 1,000,000 bytes, 5 s wait (R12).
- Response handling:
  - 200: delete accepted + duplicates + rejected IDs; increment rejected counter.
  - 413: halve batch and retry; if a single event is still too large, drop & count it.
  - 429/502/503/504/network error: keep queue; honor `Retry-After` (+ jitter) or capped exp backoff.
  - 401/403: stop sending, keep queue, mark revoked, retry after 15 minutes.
  - 400/415/422: quarantine batch and continue (never tight-loop).
  - TLS error: keep queue, never downgrade or skip verification.
"""

import email.utils
import json
import logging
import random
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse
from uuid import uuid7

import httpx2

from threatlens_agent.models import (
    EnrolRequest,
    EnrolResponse,
    EventBatchResult,
    HeartbeatRequest,
)
from threatlens_agent.outbox import Outbox, QueuedEvent

logger = logging.getLogger(__name__)

MAX_BACKOFF_SECONDS = 300.0
REVOKED_RETRY_SECONDS = 15 * 60.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

SendOutcome = Literal[
    "empty",
    "sent",
    "retry",
    "revoked",
    "quarantined",
    "tls_error",
]


@dataclass(frozen=True)
class SendResult:
    outcome: SendOutcome
    wait_seconds: float = 0.0
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    dropped: int = 0
    status_code: int | None = None
    message: str = ""


def validate_server_url(server_url: str, *, allow_loopback_http: bool = False) -> str:
    parsed = urlparse(server_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("server URL must include a hostname")
    if scheme == "https":
        return server_url.rstrip("/")
    if scheme == "http" and allow_loopback_http and host in LOOPBACK_HOSTS:
        return server_url.rstrip("/")
    raise ValueError(
        "server URL must use https:// (http:// allowed only on loopback with dev flag)"
    )


def build_ssl_context(ca_file: Path | None) -> ssl.SSLContext:
    if ca_file is not None:
        return ssl.create_default_context(cafile=str(ca_file))
    return ssl.create_default_context()


def parse_retry_after(header_value: str | None, *, now: float | None = None) -> float | None:
    if not header_value:
        return None
    raw = header_value.strip()
    if raw.isdigit():
        return min(MAX_BACKOFF_SECONDS, float(int(raw)))
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        ref = now if now is not None else time.time()
        return min(MAX_BACKOFF_SECONDS, max(0.0, dt.timestamp() - ref))
    except TypeError, ValueError:
        return None


def compute_backoff(attempt: int, retry_after: str | None = None) -> float:
    rng = random.SystemRandom()
    parsed = parse_retry_after(retry_after)
    if parsed is not None:
        return min(MAX_BACKOFF_SECONDS, parsed + rng.uniform(0.0, 1.0))
    cap = min(MAX_BACKOFF_SECONDS, 2.0 * (2 ** min(attempt, 8)))
    return rng.uniform(0.0, cap)


def build_batch_body(
    batch_id: str,
    schema_version: str,
    events: Sequence[QueuedEvent],
    *,
    sent_at: datetime | None = None,
) -> bytes:
    ts = (sent_at or datetime.now(UTC)).isoformat().replace("+00:00", "Z")
    envelope = (
        f'{{"schema_version":{json.dumps(schema_version)},'
        f'"batch_id":{json.dumps(batch_id)},'
        f'"sent_at":{json.dumps(ts)},'
        f'"events":[' + ",".join(ev.payload_json for ev in events) + "]}"
    )
    return envelope.encode("utf-8")


def _is_tls_error(exc: Exception) -> bool:
    if isinstance(exc, ssl.SSLError):
        return True
    cause = exc.__cause__
    while cause is not None:
        if isinstance(cause, ssl.SSLError):
            return True
        cause = cause.__cause__
    msg = str(exc).lower()
    return "certificate verify failed" in msg or "ssl:" in msg or "tls" in msg


class AgentSender:
    """Sends enrolment, event batches, and heartbeats using httpx2 with strict TLS."""

    def __init__(
        self,
        server_url: str,
        *,
        ca_file: Path | None = None,
        allow_loopback_http: bool = False,
        credential: str | None = None,
        batch_max_events: int = 500,
        batch_max_bytes: int = 1_000_000,
        transport: httpx2.BaseTransport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        timeout: float = 15.0,
    ) -> None:
        self.server_url = validate_server_url(server_url, allow_loopback_http=allow_loopback_http)
        self._credential = credential
        self._batch_max_events = min(500, max(1, batch_max_events))
        self._batch_max_bytes = min(1_000_000, max(1_024, batch_max_bytes))
        self._sleep = sleep_fn
        self._attempt = 0
        self._revoked = False

        verify: ssl.SSLContext | bool = (
            build_ssl_context(ca_file) if self.server_url.startswith("https://") else False
        )
        self._client = httpx2.Client(
            base_url=self.server_url,
            verify=verify,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    @property
    def is_revoked(self) -> bool:
        return self._revoked

    def set_credential(self, credential: str) -> None:
        self._credential = credential
        self._revoked = False

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AgentSender:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _auth_headers(self) -> dict[str, str]:
        if not self._credential:
            raise RuntimeError("agent credential not configured")
        return {
            "Authorization": f"Bearer {self._credential}",
            "Content-Type": "application/json",
        }

    def enrol(self, req: EnrolRequest) -> EnrolResponse:
        body = req.model_dump_json().encode("utf-8")
        resp = self._client.post(
            "/api/v1/agent/enrol",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Enrolment failed with HTTP {resp.status_code}")
        return EnrolResponse.model_validate_json(resp.text)

    def send_heartbeat(self, req: HeartbeatRequest) -> bool:
        resp = self._client.post(
            "/api/v1/agent/heartbeat",
            content=req.model_dump_json().encode("utf-8"),
            headers=self._auth_headers(),
        )
        if resp.status_code in (401, 403):
            self._revoked = True
            return False
        if resp.status_code in (200, 204):
            self._revoked = False
            return True
        logger.warning("Heartbeat returned unexpected HTTP %s", resp.status_code)
        return False

    def send_next_batch(self, outbox: Outbox) -> SendResult:
        """Peek and deliver one batch from `outbox`, applying all status-code rules."""
        events = outbox.peek_batch(
            max_events=self._batch_max_events,
            max_bytes=self._batch_max_bytes,
        )
        if not events:
            return SendResult(outcome="empty")
        return self._send_events_slice(outbox, events)

    def _send_events_slice(self, outbox: Outbox, events: Sequence[QueuedEvent]) -> SendResult:
        batch_id = str(uuid7())
        schema_version = events[0].schema_version
        body = build_batch_body(batch_id, schema_version, events)
        headers = self._auth_headers()
        # Explicitly ensure no Content-Encoding / gzip header is sent (R11).
        assert "Content-Encoding" not in headers  # noqa: S101

        try:
            resp = self._client.post("/api/v1/agent/events", content=body, headers=headers)
        except (
            httpx2.ConnectError,
            httpx2.ReadError,
            httpx2.WriteError,
            httpx2.TimeoutException,
        ) as exc:
            if _is_tls_error(exc):
                logger.error("TLS verification failed; keeping queue intact (never downgrading)")
                return SendResult(
                    outcome="tls_error",
                    wait_seconds=compute_backoff(self._attempt),
                    message="TLS verification failed",
                )
            self._attempt += 1
            wait = compute_backoff(self._attempt)
            return SendResult(
                outcome="retry",
                wait_seconds=wait,
                message=type(exc).__name__,
            )
        except ssl.SSLError:
            logger.error("TLS verification failed; keeping queue intact (never downgrading)")
            return SendResult(
                outcome="tls_error",
                wait_seconds=compute_backoff(self._attempt),
                message="TLS verification failed",
            )

        status = resp.status_code
        if status == 200:
            self._attempt = 0
            self._revoked = False
            result = EventBatchResult.model_validate_json(resp.text)
            ack_ids: list[str] = [
                *(str(eid) for eid in result.accepted),
                *(str(eid) for eid in result.duplicates),
                *(str(r.event_id) for r in result.rejected if r.event_id is not None),
            ]
            outbox.delete_event_ids(ack_ids)
            outbox.record_rejected(len(result.rejected))
            return SendResult(
                outcome="sent",
                accepted=len(result.accepted),
                duplicates=len(result.duplicates),
                rejected=len(result.rejected),
                status_code=200,
            )

        if status == 413:
            if len(events) > 1:
                mid = len(events) // 2
                left = self._send_events_slice(outbox, events[:mid])
                right = self._send_events_slice(outbox, events[mid:])
                return SendResult(
                    outcome=right.outcome if left.outcome == "sent" else left.outcome,
                    wait_seconds=max(left.wait_seconds, right.wait_seconds),
                    accepted=left.accepted + right.accepted,
                    duplicates=left.duplicates + right.duplicates,
                    rejected=left.rejected + right.rejected,
                    dropped=left.dropped + right.dropped,
                    status_code=right.status_code or left.status_code,
                )
            # Single event still exceeds server limit: drop and count it so it never blocks.
            outbox.delete_event_ids([events[0].event_id])
            outbox.record_dropped(1)
            return SendResult(
                outcome="sent",
                dropped=1,
                status_code=413,
                message="single event exceeded server limit",
            )

        if status in (429, 502, 503, 504):
            self._attempt += 1
            wait = compute_backoff(self._attempt, resp.headers.get("Retry-After"))
            return SendResult(
                outcome="retry",
                wait_seconds=wait,
                status_code=status,
                message=f"HTTP {status}",
            )

        if status in (401, 403):
            self._revoked = True
            logger.error("Device credential revoked or forbidden (HTTP %s); keeping queue", status)
            return SendResult(
                outcome="revoked",
                wait_seconds=REVOKED_RETRY_SECONDS,
                status_code=status,
                message="revoked",
            )

        if status in (400, 415, 422):
            reason = f"HTTP {status}"
            outbox.quarantine_batch(
                batch_id=batch_id,
                status_code=status,
                reason=reason,
                events=events,
            )
            logger.error("Quarantined batch %s (%s)", batch_id, reason)
            return SendResult(
                outcome="quarantined",
                status_code=status,
                message=reason,
            )

        self._attempt += 1
        return SendResult(
            outcome="retry",
            wait_seconds=compute_backoff(self._attempt),
            status_code=status,
            message=f"unexpected HTTP {status}",
        )
