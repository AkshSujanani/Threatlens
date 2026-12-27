from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.contracts.events import Event
from app.modules.detection.features import FEATURES, aligned, extract
from app.modules.detection.ml_scorer import fit, gate, load_model, rank, score_window
from tests.ingest.support import event
from tests.test_event_contracts import valid_events

START = datetime(2025, 1, 1, 12, 30, tzinfo=UTC)


def test_features() -> None:
    assert aligned(START + timedelta(minutes=14)) == START
    connection = next(e for e in valid_events() if e["category"] == "network")
    net = Event.model_validate(connection | {"occurred_at": START})
    fail = event("4625", START)
    events = [
        Event.model_validate(raw)
        for raw in [
            fail,
            event("4624", START),
            event("4672", START),
            event("4688", START),
            fail | {"auth": {"logon_type": 5}},
            fail | {"target_user": {"name": "SYSTEM"}},
            event("4625", START + timedelta(minutes=15)),
        ]
    ] + [net, net]
    features = extract(events, START, 330)
    assert tuple(features) == FEATURES
    assert list(features.values()) == pytest.approx([1, 0.5, 1, -1, 0, 1, 1, 1, 1, 1])
    history = [e.model_copy(update={"occurred_at": START - timedelta(days=30)}) for e in events]
    known = extract(events + history, START, 0)
    assert known["new_src_ip"] == known["new_process_paths"] == known["new_dst_ips"] == 0


def test_rank_and_gate() -> None:
    assert rank([1.0] * 98, 1.0) < 0.99
    assert rank([1.0] * 99, 1.0) == 0.99
    assert gate([0.99, 0.5, 0.99], 2)
    assert not gate([0.99, 0.5, 0.5, 0.99], 2)
    assert not gate([0.99, 0.99], 1)


@pytest.mark.parametrize(
    ("synthetic", "count", "expected"),
    [(False, 400, "ready"), (False, 399, "provisional"), (True, 400, "provisional")],
)
def test_roundtrip(tmp_path: Path, synthetic: bool, count: int, expected: str) -> None:
    samples = [
        (START + timedelta(minutes=i * 15), dict.fromkeys(FEATURES, float(i % 8)))
        for i in range(count)
    ]
    row = fit(samples, synthetic, tmp_path)
    assert row.state == expected
    forest = load_model(row)
    assert forest is not None
    obs = samples[-1][1]
    score = score_window(forest, row, obs)
    assert score.status.value == expected and score.p is not None
    assert score_window(load_model(row), row, obs) == score
    version = row.sklearn_version
    row.sklearn_version = "different"
    assert load_model(row) is None
    row.sklearn_version = version
    schema = row.feature_schema
    row.feature_schema = {}
    assert load_model(row) is None
    row.feature_schema = schema
    Path(row.artifact_path).write_bytes(b"tampered")
    assert score_window(load_model(row), row, obs).status == "unavailable"
