"""Tests for the single-writer SQLite WAL outbox."""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid7

from threatlens_agent.models import (
    Category,
    Endpoint,
    Event,
    Source,
    User,
)
from threatlens_agent.outbox import Outbox


def _net_event() -> Event:
    return Event(
        event_id=uuid7(),
        occurred_at=datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC),
        category=Category.NETWORK,
        action="connection_observed",
        outcome="unknown",
        source=Source(collector="poll"),
        dst=Endpoint(ip="198.51.100.1", port=443),
    )


def _auth_event() -> Event:
    return Event(
        event_id=uuid7(),
        occurred_at=datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC),
        category=Category.AUTHENTICATION,
        action="logon",
        outcome="failure",
        source=Source(collector="eventlog", channel="Security", code="4625", record_id=1),
        target_user=User(name="alice"),
    )


def _audit_event() -> Event:
    return Event(
        event_id=uuid7(),
        occurred_at=datetime(2026, 12, 26, 10, 0, 0, tzinfo=UTC),
        category=Category.AUDIT_LOG,
        action="log_cleared",
        outcome="success",
        source=Source(collector="eventlog", channel="Security", code="1102", record_id=2),
    )


def test_wal_synchronous_full_and_atomic_bookmark(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.sqlite"
    ev = _auth_event()
    with Outbox(db_path) as outbox:
        inserted, dropped = outbox.enqueue_with_bookmark(
            [ev, ev],
            channel="Security",
            bookmark_xml="<BookmarkList>rec-1</BookmarkList>",
        )
        assert inserted == 1  # deduplicated by event_id
        assert dropped == 0
        assert outbox.get_bookmark("Security") == "<BookmarkList>rec-1</BookmarkList>"
        assert outbox.stats().queue_depth == 1

    conn = sqlite3.connect(db_path)
    try:
        journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal).lower() == "wal"
    finally:
        conn.close()


def test_priority_eviction_preserves_high_priority_over_network(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.sqlite"
    with Outbox(db_path, max_rows=5, max_bytes=1024 * 1024) as outbox:
        critical = [_audit_event(), _auth_event()]
        low = [_net_event() for _ in range(10)]
        outbox.enqueue_with_bookmark(critical + low)

        stats = outbox.stats()
        assert stats.queue_depth == 5
        assert stats.dropped_count == 7
        remaining = outbox.peek_batch(max_events=50)
        cats = [item.category for item in remaining]
        assert "audit_log" in cats
        assert "authentication" in cats


def test_never_mixes_schema_version_in_one_batch(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.sqlite"
    with Outbox(db_path) as outbox:
        outbox.enqueue_with_bookmark([_auth_event()], schema_version="1.0")
        outbox.enqueue_with_bookmark([_auth_event()], schema_version="2.0")

        first = outbox.peek_batch(max_events=10)
        assert len(first) == 1
        assert first[0].schema_version == "1.0"
        outbox.delete_event_ids([first[0].event_id])

        second = outbox.peek_batch(max_events=10)
        assert len(second) == 1
        assert second[0].schema_version == "2.0"


def test_quarantine_removes_from_active_queue(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.sqlite"
    with Outbox(db_path) as outbox:
        outbox.enqueue_with_bookmark([_auth_event()])
        batch = outbox.peek_batch()
        outbox.quarantine_batch(batch_id="b-1", status_code=422, reason="HTTP 422", events=batch)
        stats = outbox.stats()
        assert stats.queue_depth == 0
        assert stats.quarantined_count == 1
