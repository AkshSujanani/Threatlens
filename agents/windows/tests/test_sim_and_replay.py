"""Tests for deterministic simulator scenarios and replay label exclusion."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest

from threatlens_agent.collectors.replay import FORBIDDEN_LABEL_KEYS, load_replay_events
from threatlens_sim.generator import SCENARIOS, generate_scenario, write_scenario_files


def test_generator_is_deterministic_per_seed(tmp_path: Path) -> None:
    for scenario in SCENARIOS:
        ev1, lbl1 = write_scenario_files(scenario, seed=42, out_dir=tmp_path / "a")
        ev2, lbl2 = write_scenario_files(scenario, seed=42, out_dir=tmp_path / "b")
        assert ev1.read_bytes() == ev2.read_bytes()
        assert lbl1.read_bytes() == lbl2.read_bytes()

        ev3, _ = write_scenario_files(scenario, seed=99, out_dir=tmp_path / "c")
        assert ev1.read_bytes() != ev3.read_bytes()


def test_persistence_scenario_shares_one_logon_id_plus_7045() -> None:
    events, labels = generate_scenario("persistence", seed=42)
    by_code = {ev.source.code: ev for ev in events}
    assert {"4720", "4732", "4698", "7045"}.issubset(by_code)

    logon_ids = {
        by_code[code].actor.logon_id  # type: ignore[union-attr]
        for code in ("4720", "4732", "4698")
    }
    assert len(logon_ids) == 1
    assert None not in logon_ids
    assert all(ev.synthetic is True for ev in events)
    assert all(lbl.malicious for lbl in labels)


def test_brute_force_success_has_10_plus_failures_then_success_within_15m() -> None:
    events, _ = generate_scenario("brute_force_success", seed=42)
    failures = [e for e in events if e.source.code == "4625"]
    successes = [e for e in events if e.source.code == "4624"]
    assert len(failures) >= 10
    assert len(successes) == 1
    assert (successes[0].occurred_at - failures[0].occurred_at).total_seconds() <= 15 * 60


def test_replay_excludes_labels_and_forces_synthetic_and_uuidv5(tmp_path: Path) -> None:
    ev_path, lbl_path = write_scenario_files("persistence", seed=42, out_dir=tmp_path)
    device_id = UUID("0198f3a0-0000-7000-8000-000000000202")

    with pytest.raises(ValueError, match="labels"):
        load_replay_events(lbl_path, device_id=device_id)

    replayed_a = load_replay_events(ev_path, device_id=device_id)
    replayed_b = load_replay_events(ev_path, device_id=device_id)
    assert [e.event_id for e in replayed_a] == [e.event_id for e in replayed_b]
    assert all(e.synthetic is True for e in replayed_a)

    # Confirm no label key ever appears in serialized replay payload.
    for ev in replayed_a:
        raw_text = json.dumps(ev.to_wire_dict()).lower()
        for forbidden in FORBIDDEN_LABEL_KEYS:
            assert f'"{forbidden}"' not in raw_text

    shifted = load_replay_events(
        ev_path,
        device_id=device_id,
        shift_to_now=True,
        now=datetime(2026, 12, 26, 18, 0, 0, tzinfo=UTC),
    )
    assert max(e.occurred_at for e in shifted) == datetime(2026, 12, 26, 18, 0, 0, tzinfo=UTC)

    bad_path = tmp_path / "bad.jsonl"
    bad_obj = replayed_a[0].to_wire_dict()
    bad_obj["malicious"] = True
    bad_path.write_text(json.dumps(bad_obj) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden"):
        load_replay_events(bad_path, device_id=device_id)
