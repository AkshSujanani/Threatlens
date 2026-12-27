"""Clock-aligned, nonempty windows. Keep human-readable counts until vectorization."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from math import cos, log1p, sin, tau

from app.contracts.events import Event

WINDOW = timedelta(minutes=15)
LOOKBACK = timedelta(days=30)
FEATURES = (
    "failed_logons",
    "failed_logon_ratio",
    "new_src_ip",
    "hour_sin",
    "hour_cos",
    "unique_processes",
    "new_process_paths",
    "net_connections",
    "new_dst_ips",
    "privileged_logons",
)
LOG_COUNTS = {"failed_logons", "new_process_paths", "net_connections", "new_dst_ips"}


def aligned(at: datetime) -> datetime:
    utc = at.astimezone(UTC)
    return utc.replace(minute=utc.minute // 15 * 15, second=0, microsecond=0)


def vector(features: dict[str, float]) -> list[float]:
    return [log1p(features[k]) if k in LOG_COUNTS else features[k] for k in FEATURES]


@dataclass
class Activity:
    sources: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    destinations: set[str] = field(default_factory=set)
    processes: set[str] = field(default_factory=set)
    connections: set[tuple[str, str, int | None, str | None]] = field(default_factory=set)
    failed: int = 0
    success: int = 0
    privileged: int = 0

    def add(self, event: Event) -> None:
        if event.category == "authentication":
            user = event.target_user
            if (event.auth and event.auth.logon_type == 5) or (
                user and (user.sid == "S-1-5-18" or (user.name or "").casefold() == "system")
            ):
                return
            if event.source.code == "4672":
                self.privileged += 1
            elif event.source.code in ("4624", "4625"):
                self.failed += int(event.source.code == "4625")
                self.success += int(event.source.code == "4624")
                if event.src and event.src.ip:
                    self.sources.add(str(event.src.ip))
        process = event.process
        name = (
            (
                process.name
                or process.path
                or (str(process.pid) if process.pid is not None else "")
            ).casefold()
            if process
            else ""
        )
        if event.category == "process" and process:
            if name:
                self.processes.add(name)
            if process.path:
                self.paths.add(process.path.casefold())
        if event.category == "network" and event.dst and event.dst.ip:
            ip = str(event.dst.ip)
            self.destinations.add(ip)
            protocol = event.network.protocol if event.network else None
            self.connections.add((name, ip, event.dst.port, protocol and protocol.casefold()))


def extract(events: Iterable[Event], start: datetime, offset: int | None) -> dict[str, float]:
    """Input is one host's history, including the target quarter hour."""
    history, current = Activity(), Activity()
    for event in events:
        if start - LOOKBACK <= event.occurred_at < start:
            history.add(event)
        elif start <= event.occurred_at < start + WINDOW:
            current.add(event)
    return summarize(current, history, start, offset)


def summarize(
    current: Activity, history: Activity, start: datetime, offset: int | None
) -> dict[str, float]:
    local = start.astimezone(UTC) + timedelta(minutes=offset or 0)
    angle = tau * (local.hour + local.minute / 60) / 24
    return {
        "failed_logons": current.failed,
        "failed_logon_ratio": current.failed / max(1, current.failed + current.success),
        "new_src_ip": int(bool(current.sources - history.sources)),
        "hour_sin": sin(angle),
        "hour_cos": cos(angle),
        "unique_processes": len(current.processes),
        "new_process_paths": len(current.paths - history.paths),
        "net_connections": len(current.connections),
        "new_dst_ips": len(current.destinations - history.destinations),
        "privileged_logons": current.privileged,
    }
