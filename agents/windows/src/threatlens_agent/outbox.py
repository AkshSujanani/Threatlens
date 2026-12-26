"""Single-writer SQLite WAL outbox with atomic bookmark updates and priority eviction.

Windows Python 3.14 ships SQLite 3.50.4, which is affected by the WAL-reset bug when two or
more connections write or checkpoint concurrently. This module therefore serializes all writes
through one SQLite connection (guarded by an in-process lock) with `synchronous=FULL`.
"""

import json
import sqlite3
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from threatlens_agent import SCHEMA_VERSION
from threatlens_agent.models import Category, Event

DEFAULT_MAX_ROWS = 100_000
DEFAULT_MAX_BYTES = 100 * 1024 * 1024  # 100 MiB

# Higher number = kept longer when the queue reaches capacity.
CATEGORY_PRIORITY: dict[str, int] = {
    Category.AUDIT_LOG: 5,
    Category.SECURITY_CONTROL: 5,
    Category.AUTHENTICATION: 4,
    Category.ACCOUNT: 4,
    Category.SERVICE: 3,
    Category.SCHEDULED_TASK: 3,
    Category.PROCESS: 2,
    Category.AGENT: 2,
    Category.NETWORK: 1,
}


@dataclass(frozen=True)
class QueuedEvent:
    rowid: int
    event_id: str
    schema_version: str
    category: str
    priority: int
    payload_json: str
    payload_bytes: int
    queued_at: float


@dataclass(frozen=True)
class OutboxStats:
    queue_depth: int
    total_bytes: int
    oldest_queued_seconds: int
    dropped_count: int
    rejected_count: int
    quarantined_count: int


class Outbox:
    """Single-writer SQLite outbox storing pending events, channel bookmarks, and counters."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        max_rows: int = DEFAULT_MAX_ROWS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._max_rows = max_rows
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    schema_version TEXT NOT NULL,
                    category TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    queued_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_evict ON events (priority ASC, rowid ASC)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_version "
                "ON events (schema_version, rowid ASC)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bookmarks (
                    channel TEXT PRIMARY KEY,
                    bookmark_xml TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    quarantined_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                )
                """
            )
            for name in ("dropped_count", "rejected_count"):
                self._conn.execute(
                    "INSERT OR IGNORE INTO counters (name, value) VALUES (?, 0)",
                    (name,),
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Outbox:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_bookmark(self, channel: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT bookmark_xml FROM bookmarks WHERE channel = ?",
                (channel,),
            ).fetchone()
            return str(row["bookmark_xml"]) if row is not None else None

    def enqueue_with_bookmark(
        self,
        events: Sequence[Event],
        *,
        channel: str | None = None,
        bookmark_xml: str | None = None,
        schema_version: str = SCHEMA_VERSION,
    ) -> tuple[int, int]:
        """Atomically persist events, optional channel bookmark, and apply priority eviction.

        Returns `(inserted_count, dropped_count_this_call)`.
        """
        now_ts = time.time()
        now_iso = datetime.now(UTC).isoformat()
        inserted = 0
        with self._lock, self._conn:
            for ev in events:
                payload = json.dumps(ev.to_wire_dict(), separators=(",", ":"), ensure_ascii=False)
                payload_bytes = len(payload.encode("utf-8"))
                priority = CATEGORY_PRIORITY.get(ev.category, 1)
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO events (
                        event_id, schema_version, category, priority,
                        payload_json, payload_bytes, queued_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(ev.event_id),
                        schema_version,
                        str(ev.category),
                        priority,
                        payload,
                        payload_bytes,
                        now_ts,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1

            if channel is not None and bookmark_xml is not None:
                self._conn.execute(
                    """
                    INSERT INTO bookmarks (channel, bookmark_xml, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(channel) DO UPDATE SET
                        bookmark_xml = excluded.bookmark_xml,
                        updated_at = excluded.updated_at
                    """,
                    (channel, bookmark_xml, now_iso),
                )

            dropped = self._evict_locked()
            if dropped > 0:
                self._conn.execute(
                    "UPDATE counters SET value = value + ? WHERE name = 'dropped_count'",
                    (dropped,),
                )
        return inserted, dropped

    def _evict_locked(self) -> int:
        dropped = 0
        row = self._conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(payload_bytes), 0) AS bytes FROM events"
        ).fetchone()
        count = int(row["cnt"])
        total_bytes = int(row["bytes"])

        while count > self._max_rows or total_bytes > self._max_bytes:
            victims = self._conn.execute(
                """
                SELECT rowid, payload_bytes
                FROM events
                ORDER BY priority ASC, rowid ASC
                LIMIT 64
                """
            ).fetchall()
            if not victims:
                break
            to_delete: list[int] = []
            for v in victims:
                if count <= self._max_rows and total_bytes <= self._max_bytes:
                    break
                to_delete.append(int(v["rowid"]))
                count -= 1
                total_bytes -= int(v["payload_bytes"])
                dropped += 1
            if not to_delete:
                break
            placeholders = ",".join("?" for _ in to_delete)
            # Safe: placeholders contains only `?` characters and length matches `to_delete`.
            self._conn.execute(
                f"DELETE FROM events WHERE rowid IN ({placeholders})",  # noqa: S608
                to_delete,
            )
        return dropped

    def peek_batch(self, max_events: int = 500, max_bytes: int = 1_000_000) -> list[QueuedEvent]:
        """Return up to `max_events` / `max_bytes` sharing a single `schema_version`."""
        with self._lock:
            first = self._conn.execute(
                "SELECT schema_version FROM events ORDER BY rowid ASC LIMIT 1"
            ).fetchone()
            if first is None:
                return []
            batch_version = str(first["schema_version"])
            rows = self._conn.execute(
                """
                SELECT rowid, event_id, schema_version, category, priority,
                       payload_json, payload_bytes, queued_at
                FROM events
                WHERE schema_version = ?
                ORDER BY rowid ASC
                LIMIT ?
                """,
                (batch_version, max_events),
            ).fetchall()

        batch: list[QueuedEvent] = []
        # Reserve headroom for JSON batch envelope bytes.
        running_bytes = 256
        for r in rows:
            item_bytes = int(r["payload_bytes"]) + 1
            if batch and running_bytes + item_bytes > max_bytes:
                break
            batch.append(
                QueuedEvent(
                    rowid=int(r["rowid"]),
                    event_id=str(r["event_id"]),
                    schema_version=str(r["schema_version"]),
                    category=str(r["category"]),
                    priority=int(r["priority"]),
                    payload_json=str(r["payload_json"]),
                    payload_bytes=int(r["payload_bytes"]),
                    queued_at=float(r["queued_at"]),
                )
            )
            running_bytes += item_bytes
        return batch

    def delete_event_ids(self, event_ids: Sequence[str | UUID]) -> int:
        if not event_ids:
            return 0
        ids = [str(eid) for eid in event_ids]
        deleted = 0
        with self._lock, self._conn:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                cur = self._conn.execute(
                    f"DELETE FROM events WHERE event_id IN ({placeholders})",  # noqa: S608
                    chunk,
                )
                deleted += cur.rowcount
        return deleted

    def record_rejected(self, count: int) -> None:
        if count <= 0:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE counters SET value = value + ? WHERE name = 'rejected_count'",
                (count,),
            )

    def record_dropped(self, count: int) -> None:
        if count <= 0:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE counters SET value = value + ? WHERE name = 'dropped_count'",
                (count,),
            )

    def quarantine_batch(
        self,
        *,
        batch_id: str,
        status_code: int,
        reason: str,
        events: Sequence[QueuedEvent],
    ) -> None:
        """Move an unprocessable batch (400/415/422) out of the active queue for inspection."""
        payload = "[" + ",".join(ev.payload_json for ev in events) + "]"
        now_iso = datetime.now(UTC).isoformat()
        ids = [ev.event_id for ev in events]
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO quarantine (batch_id, status_code, reason, payload_json, quarantined_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (batch_id, status_code, reason[:512], payload, now_iso),
            )
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                self._conn.execute(
                    f"DELETE FROM events WHERE event_id IN ({placeholders})",  # noqa: S608
                    chunk,
                )

    def stats(self) -> OutboxStats:
        now_ts = time.time()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(SUM(payload_bytes), 0) AS bytes,
                       MIN(queued_at) AS oldest
                FROM events
                """
            ).fetchone()
            counters = {
                str(r["name"]): int(r["value"])
                for r in self._conn.execute("SELECT name, value FROM counters").fetchall()
            }
            q_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM quarantine").fetchone()
        oldest_val = row["oldest"]
        oldest_age = max(0, int(now_ts - float(oldest_val))) if oldest_val is not None else 0
        return OutboxStats(
            queue_depth=int(row["cnt"]),
            total_bytes=int(row["bytes"]),
            oldest_queued_seconds=oldest_age,
            dropped_count=counters.get("dropped_count", 0),
            rejected_count=counters.get("rejected_count", 0),
            quarantined_count=int(q_row["cnt"]),
        )
