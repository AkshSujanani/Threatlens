"""JSONL replay reader feeding synthetic events through the real outbox and sender.

Guarantees:
- Forces `synthetic=True` on every replayed event (R6).
- Derives deterministic UUIDv5 IDs from `(device_id, run_id, line_number)` (R10).
- Never sends label fields (`label`, `labels`, `malicious`, `scenario`, `expected_rule`).
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5

from threatlens_agent.models import Event
from threatlens_agent.normalize import EVENT_ID_NAMESPACE

FORBIDDEN_LABEL_KEYS = frozenset({"label", "labels", "malicious", "scenario", "expected_rule"})


def compute_replay_event_id(device_id: UUID, run_id: str, line_number: int) -> UUID:
    return uuid5(EVENT_ID_NAMESPACE, f"replay|{device_id}|{run_id}|{line_number}")


def default_run_id(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    return f"file-{digest}"


def _assert_no_label_keys(obj: object) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in FORBIDDEN_LABEL_KEYS:
                raise ValueError(f"label key {key!r} is forbidden in replay stream")
            _assert_no_label_keys(value)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_label_keys(item)


def load_replay_events(
    path: Path,
    *,
    device_id: UUID,
    run_id: str | None = None,
    shift_to_now: bool = False,
    now: datetime | None = None,
) -> list[Event]:
    """Read a JSONL scenario file and produce validated synthetic `Event` objects."""
    if path.name.endswith(".labels.jsonl"):
        raise ValueError("refusing to replay a labels file")

    resolved_run_id = run_id or default_run_id(path)
    raw_items: list[tuple[int, dict[str, object]]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise ValueError(f"line {line_no} is not a JSON object")
        _assert_no_label_keys(parsed)
        raw_items.append((line_no, parsed))

    if not raw_items:
        return []

    shift_delta = timedelta(0)
    if shift_to_now:
        parsed_events_for_time = [
            Event.model_validate(
                {
                    **item,
                    "event_id": str(compute_replay_event_id(device_id, resolved_run_id, line_no)),
                    "synthetic": True,
                }
            )
            for line_no, item in raw_items
        ]
        latest_ts = max(ev.occurred_at for ev in parsed_events_for_time)
        target_now = now or datetime.now(UTC)
        shift_delta = target_now - latest_ts

    events: list[Event] = []
    for line_no, item in raw_items:
        candidate = dict(item)
        candidate["event_id"] = str(compute_replay_event_id(device_id, resolved_run_id, line_no))
        candidate["synthetic"] = True
        ev = Event.model_validate(candidate)
        if shift_delta != timedelta(0):
            ev = ev.model_copy(
                update={"occurred_at": (ev.occurred_at + shift_delta).astimezone(UTC)}
            )
        events.append(ev)
    return events
