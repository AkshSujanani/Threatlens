"""Low-rate psutil network connection collector (R25).

Polls every 30 seconds and emits each unique `(process_name, remote_ip, remote_port, protocol)`
tuple AT MOST ONCE per clock-aligned 15-minute window.
"""

import ipaddress
import logging
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid7

import psutil

from threatlens_agent.collectors.base import EmitFn
from threatlens_agent.models import (
    Category,
    CollectorHealth,
    Endpoint,
    Event,
    Network,
    Process,
    Source,
)

logger = logging.getLogger(__name__)

WINDOW_SECONDS = 15 * 60


@dataclass(frozen=True)
class ObservedConnection:
    pid: int | None
    process_name: str
    process_path: str | None
    local_ip: str | None
    local_port: int | None
    remote_ip: str
    remote_port: int
    protocol: str
    state: str | None


def window_bucket(timestamp: float) -> int:
    """Return the clock-aligned 15-minute window bucket for a POSIX timestamp."""
    return int(timestamp) // WINDOW_SECONDS


def _protocol_name(sock_type: int) -> str:
    if sock_type == socket.SOCK_STREAM:
        return "tcp"
    if sock_type == socket.SOCK_DGRAM:
        return "udp"
    return "unknown"


def _is_loopback(ip_text: str) -> bool:
    try:
        return ipaddress.ip_address(ip_text).is_loopback
    except ValueError:
        return False


def snapshot_connections() -> list[ObservedConnection]:
    """Capture current outbound/connected sockets via psutil, skipping inaccessible processes."""
    results: list[ObservedConnection] = []
    proc_cache: dict[int, tuple[str, str | None]] = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied, PermissionError:
        return results

    for conn in conns:
        if not conn.raddr:
            continue
        remote_ip = str(conn.raddr.ip)
        remote_port = int(conn.raddr.port)
        if _is_loopback(remote_ip):
            continue
        local_ip = str(conn.laddr.ip) if conn.laddr else None
        local_port = int(conn.laddr.port) if conn.laddr else None
        pid = conn.pid
        proc_name = "unknown"
        proc_path: str | None = None
        if pid is not None:
            if pid in proc_cache:
                proc_name, proc_path = proc_cache[pid]
            else:
                try:
                    proc = psutil.Process(pid)
                    proc_name = proc.name()
                    proc_path = proc.exe() or None
                except psutil.NoSuchProcess, psutil.AccessDenied, PermissionError:
                    proc_name = f"pid:{pid}"
                    proc_path = None
                proc_cache[pid] = (proc_name, proc_path)

        state = str(conn.status).lower() if conn.status else None
        results.append(
            ObservedConnection(
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                protocol=_protocol_name(int(conn.type)),
                state=state,
            )
        )
    return results


class PsutilNetCollector:
    """Emits unique `(process, remote_ip, port, protocol)` tuples once per 15-min window."""

    name = "psutil_net"

    def __init__(
        self,
        *,
        poll_interval_seconds: float = 30.0,
        snapshot_fn: Callable[[], list[ObservedConnection]] = snapshot_connections,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self._poll_interval = poll_interval_seconds
        self._snapshot = snapshot_fn
        self._clock = clock_fn
        self._current_bucket: int | None = None
        self._seen: set[tuple[str, str, int, str]] = set()
        self._health = CollectorHealth.OK

    def health(self) -> CollectorHealth:
        return self._health

    def poll_once(self, emit: EmitFn) -> list[Event]:
        now = self._clock()
        bucket = window_bucket(now)
        if self._current_bucket != bucket:
            self._current_bucket = bucket
            self._seen.clear()

        try:
            conns = self._snapshot()
        except Exception:
            logger.exception("psutil network poll failed")
            self._health = CollectorHealth.ERROR
            return []

        self._health = CollectorHealth.OK
        occurred_at = datetime.fromtimestamp(now, tz=UTC)
        events: list[Event] = []
        for conn in conns:
            dedup_tuple = (
                conn.process_name.lower(),
                conn.remote_ip,
                conn.remote_port,
                conn.protocol,
            )
            if dedup_tuple in self._seen:
                continue
            self._seen.add(dedup_tuple)
            src = Endpoint(ip=conn.local_ip, port=conn.local_port) if conn.local_ip else None
            events.append(
                Event(
                    event_id=uuid7(),
                    occurred_at=occurred_at,
                    category=Category.NETWORK,
                    action="connection_observed",
                    outcome="unknown",
                    synthetic=False,
                    source=Source(collector="poll"),
                    process=Process(
                        pid=conn.pid,
                        name=conn.process_name,
                        path=conn.process_path,
                    ),
                    src=src,
                    dst=Endpoint(ip=conn.remote_ip, port=conn.remote_port),
                    network=Network(
                        protocol=conn.protocol,
                        direction="outbound",
                        state=conn.state,
                    ),
                )
            )

        if events:
            emit(events, None, None)
        return events

    def run(self, emit: EmitFn, stop: threading.Event) -> None:
        while not stop.is_set():
            self.poll_once(emit)
            stop.wait(self._poll_interval)
