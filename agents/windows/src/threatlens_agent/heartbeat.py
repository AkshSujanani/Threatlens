"""Heartbeat payload builder (60 s interval, R26)."""

from collections.abc import Sequence
from datetime import UTC, datetime

from threatlens_agent import AGENT_VERSION
from threatlens_agent.models import CollectorStatus, CommandLineMode, HeartbeatRequest
from threatlens_agent.outbox import Outbox


def local_utc_offset_minutes() -> int:
    local_now = datetime.now().astimezone()
    offset = local_now.utcoffset()
    if offset is None:
        return 0
    return int(offset.total_seconds() // 60)


def build_heartbeat(
    outbox: Outbox,
    *,
    command_line_mode: CommandLineMode,
    collectors: Sequence[CollectorStatus],
    agent_version: str = AGENT_VERSION,
) -> HeartbeatRequest:
    stats = outbox.stats()
    return HeartbeatRequest(
        agent_version=agent_version,
        sent_at=datetime.now(UTC),
        utc_offset_minutes=local_utc_offset_minutes(),
        queue_depth=stats.queue_depth,
        oldest_queued_seconds=stats.oldest_queued_seconds,
        dropped_count=stats.dropped_count,
        rejected_count=stats.rejected_count,
        command_line_mode=command_line_mode,
        collectors=list(collectors),
    )
