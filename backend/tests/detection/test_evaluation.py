from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path

import pytest

from tests.risk.test_formula import inputs


def test_blind_evaluation_protocol(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3]))
    evaluation = import_module("ml.evaluate")
    rows = []
    for seed in range(5):
        for i in range(4):
            start = datetime(2025, 1, 1, tzinfo=UTC) + timedelta(minutes=15 * i)
            attack = i == 3
            x = (
                inputs(p=0.99)
                if attack
                else inputs(severity=None, rule_id=None, rule_confidence=0, p=0.5)
            )
            rows.append(
                evaluation.Window.parse(
                    {
                        "start": start.isoformat(),
                        "seed": seed,
                        "split": "validation" if i < 2 else "test",
                        "host": "host",
                        "episode": "e" if attack else None,
                        "inputs": [x.model_dump(mode="json")],
                        "latency": {"rule": 1, "ml": 600, "hybrid": 1},
                    }
                )
            )
    report = evaluation.evaluate(rows)
    for system in evaluation.SYSTEMS:
        assert report[system]["episode_recall"]["low95"] == 1
        assert report[system]["fpr"]["high95"] == 0
        assert report[system]["pr_auc"]["mean"] == 1
    assert report["ml"]["latency_p95"]["mean"] == 600
    assert len(report["band_changes"]) == 16
    with pytest.raises(ValueError, match="Duplicate"):
        evaluation.evaluate([*rows, rows[0]])
