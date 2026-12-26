"""Tests for psutil_net 15-min window deduplication and Event Log helper logic."""

from collections.abc import Sequence

from threatlens_agent.collectors.eventlog import (
    DEFAULT_CHANNELS,
    ERROR_ACCESS_DENIED,
    ERROR_EVT_CHANNEL_NOT_FOUND,
    ERROR_NOT_FOUND,
    classify_winerror,
    make_collection_gap_event,
    parse_wevtutil_events,
)
from threatlens_agent.collectors.psutil_net import (
    WINDOW_SECONDS,
    ObservedConnection,
    PsutilNetCollector,
)
from threatlens_agent.models import Category, CollectorHealth, Event


def test_psutil_net_deduplicates_within_15_min_window() -> None:
    now = [float(WINDOW_SECONDS * 100 + 30)]
    conn = ObservedConnection(
        pid=1234,
        process_name="sync.exe",
        process_path=r"C:\Users\Public\sync.exe",
        local_ip="192.0.2.10",
        local_port=50001,
        remote_ip="198.51.100.23",
        remote_port=443,
        protocol="tcp",
        state="established",
    )
    emitted: list[Event] = []

    def emit(events: Sequence[Event], _channel: str | None, _bm: str | None) -> None:
        emitted.extend(events)

    collector = PsutilNetCollector(snapshot_fn=lambda: [conn], clock_fn=lambda: now[0])
    # Same window: emitted once.
    assert len(collector.poll_once(emit)) == 1
    assert len(collector.poll_once(emit)) == 0

    # Advance inside same 15-min bucket: still suppressed.
    now[0] += 300
    assert len(collector.poll_once(emit)) == 0

    # Advance into next clock-aligned 15-min bucket: emitted once again.
    now[0] = float(WINDOW_SECONDS * 101 + 5)
    assert len(collector.poll_once(emit)) == 1
    assert len(emitted) == 2
    assert all(e.category == Category.NETWORK for e in emitted)


def test_eventlog_channels_and_health_classification() -> None:
    by_name = {c.name: c for c in DEFAULT_CHANNELS}
    assert set(by_name["security"].event_ids) == {
        4624,
        4625,
        4672,
        4688,
        4697,
        4698,
        4719,
        4720,
        4732,
        1102,
    }
    assert set(by_name["system"].event_ids) == {7045, 104}
    assert set(by_name["defender"].event_ids) == {1116, 5001, 5007, 5010, 5012}

    assert classify_winerror(ERROR_ACCESS_DENIED) == CollectorHealth.ACCESS_DENIED
    assert classify_winerror(ERROR_EVT_CHANNEL_NOT_FOUND) == CollectorHealth.AUDIT_DISABLED
    assert classify_winerror(ERROR_NOT_FOUND) == CollectorHealth.GAP

    gap = make_collection_gap_event("Security")
    assert gap.category == Category.AGENT
    assert gap.action == "collection_gap"
    assert gap.source.channel == "Security"

    blocks = parse_wevtutil_events("<Event><System/></Event>\nnoise\n<Event><System/></Event>")
    assert len(blocks) == 2
