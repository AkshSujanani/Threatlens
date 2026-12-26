"""The golden files in shared/examples/events/ and the wire contract must agree."""

import json
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest
from pydantic import ValidationError

from app.contracts.enums import RejectionCode
from app.contracts.events import Category
from app.contracts.ingest import (
    MAX_BATCH_BODY_BYTES,
    MAX_EVENT_BYTES,
    MAX_EVENTS_PER_BATCH,
    EventBatch,
    RejectedEvent,
    event_adapter,
)

EXAMPLES = Path(__file__).resolve().parents[2] / "shared" / "examples" / "events"
VALID = sorted(EXAMPLES.glob("valid_*.json"))
INVALID = sorted(EXAMPLES.glob("invalid_*.json"))

EVENT_ID_NAMESPACE = uuid5(NAMESPACE_DNS, "events.threatlens.invalid")
EXAMPLE_DEVICE_ID = "0198f3a0-0000-7000-8000-000000000001"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def valid_events() -> list[dict[str, Any]]:
    return [event for path in VALID for event in load(path)["events"]]


def valid_event(code: str) -> dict[str, Any]:
    return next(e for e in valid_events() if e["source"].get("code") == code)


def by_name(path: Path) -> str:
    return path.stem


def test_enough_golden_files() -> None:
    assert len(VALID) + len(INVALID) >= 10


@pytest.mark.parametrize("path", VALID, ids=by_name)
def test_valid_batch_is_accepted(path: Path) -> None:
    assert path.stat().st_size <= MAX_BATCH_BODY_BYTES
    batch = EventBatch.model_validate(load(path))
    for raw in batch.events:
        event = event_adapter.validate_python(raw)
        # Storing and reloading the event must not change it.
        assert event_adapter.validate_json(event_adapter.dump_json(event)) == event


def test_valid_files_cover_every_collected_event() -> None:
    codes = {e["source"].get("code") for e in valid_events()}
    assert codes >= {
        *("4624", "4625", "4672", "4688", "4697", "4698", "4719", "4720", "4732", "1102"),
        *("7045", "104", "5001", "5007", "1116"),
    }
    assert {e["action"] for e in valid_events()} >= {"connection_observed", "collection_gap"}
    assert {e["category"] for e in valid_events()} == set(Category)


def test_log_event_ids_follow_the_documented_recipe() -> None:
    for event in valid_events():
        source = event["source"]
        if source["collector"] != "eventlog":
            continue
        system_time = event["occurred_at"].replace("Z", "0Z")
        key = "|".join(
            [
                EXAMPLE_DEVICE_ID,
                source["channel"],
                str(source["record_id"]),
                system_time,
                source["code"],
            ]
        )
        assert UUID(event["event_id"]) == uuid5(EVENT_ID_NAMESPACE, key)


@pytest.mark.parametrize("path", INVALID, ids=by_name)
def test_invalid_event_is_rejected_for_the_documented_reason(path: Path) -> None:
    case = load(path)
    batch = EventBatch.model_validate(case["batch"])  # the envelope itself is fine
    good, bad = batch.events
    event_adapter.validate_python(good)

    expected = RejectedEvent.model_validate(case["expected_rejection"])
    assert expected.index == 1
    size = len(json.dumps(bad, separators=(",", ":")).encode())
    match expected.code:
        case RejectionCode.EVENT_TOO_LARGE:
            assert size > MAX_EVENT_BYTES
        case RejectionCode.SYNTHETIC_MISMATCH:
            event = event_adapter.validate_python(bad)
            assert event.synthetic != (case["device_kind"] == "simulator")
        case RejectionCode.INVALID_EVENT:
            assert size <= MAX_EVENT_BYTES
            with pytest.raises(ValidationError):
                event_adapter.validate_python(bad)


def test_every_rejection_code_has_an_example() -> None:
    assert {load(p)["expected_rejection"]["code"] for p in INVALID} == set(RejectionCode)


@pytest.mark.parametrize("field", ["device_id", "platform", "raw", "schema_version", "risk_score"])
def test_event_rejects_fields_outside_the_contract(field: str) -> None:
    with pytest.raises(ValidationError):
        event_adapter.validate_python({**valid_event("4720"), field: "x"})


@pytest.mark.parametrize(
    ("category", "missing"),
    [
        ("authentication", "target_user"),
        ("process", "process"),
        ("service", "service"),
        ("scheduled_task", "task"),
        ("network", "dst"),
        ("security_control", "control"),
    ],
)
def test_category_requires_its_object(category: str, missing: str) -> None:
    raw = next(e for e in valid_events() if e["category"] == category)
    without = {key: value for key, value in raw.items() if key != missing}
    with pytest.raises(ValidationError, match=f"requires {missing}"):
        event_adapter.validate_python(without)


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": "2.0"},
        {"sent_at": "2026-12-26T10:00:00"},
        {"device_id": EXAMPLE_DEVICE_ID},
        {"events": []},
        {"events": [{}] * (MAX_EVENTS_PER_BATCH + 1)},
    ],
    ids=["version", "naive_sent_at", "device_id", "empty", "too_many"],
)
def test_bad_envelope_is_rejected(change: dict[str, Any]) -> None:
    body = load(EXAMPLES / "valid_4720_user_created.json")
    with pytest.raises(ValidationError):
        EventBatch.model_validate({**body, **change})


def test_full_batch_is_allowed() -> None:
    body = load(EXAMPLES / "valid_4720_user_created.json")
    body["events"] = body["events"] * MAX_EVENTS_PER_BATCH
    assert len(EventBatch.model_validate(body).events) == MAX_EVENTS_PER_BATCH
