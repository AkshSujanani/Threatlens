"""Contract validation tests against shared/examples/events/*.json."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from threatlens_agent.models import Event, EventBatch
from threatlens_sim.generator import SCENARIOS, generate_scenario

EXAMPLES_DIR = Path(__file__).resolve().parents[3] / "shared" / "examples" / "events"
MAX_EVENT_BYTES = 65_536


def test_all_valid_golden_examples_validate_strictly() -> None:
    files = sorted(EXAMPLES_DIR.glob("valid_*.json"))
    assert len(files) >= 10
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        batch = EventBatch.model_validate(data)
        assert len(batch.events) >= 1


def test_all_invalid_golden_examples_behave_as_expected() -> None:
    files = sorted(EXAMPLES_DIR.glob("invalid_*.json"))
    assert files
    for path in files:
        wrapper = json.loads(path.read_text(encoding="utf-8"))
        raw_events = wrapper["batch"]["events"]
        # Event 0 is always valid.
        Event.model_validate(raw_events[0])
        expected_code = wrapper["expected_rejection"]["code"]
        ev1 = raw_events[1]
        if expected_code == "event_too_large":
            serialized = json.dumps(ev1).encode("utf-8")
            assert len(serialized) > MAX_EVENT_BYTES
        elif expected_code == "synthetic_mismatch":
            assert bool(ev1["synthetic"]) != (wrapper["device_kind"] == "simulator")
        else:
            with pytest.raises(ValidationError):
                Event.model_validate(ev1)


def test_all_simulator_scenarios_validate_against_wire_contract() -> None:
    for scenario in SCENARIOS:
        events, labels = generate_scenario(scenario, seed=42)
        assert len(events) == len(labels)
        for ev in events:
            roundtrip = Event.model_validate(ev.to_wire_dict())
            assert roundtrip.synthetic is True
            assert len(json.dumps(ev.to_wire_dict()).encode("utf-8")) <= MAX_EVENT_BYTES
