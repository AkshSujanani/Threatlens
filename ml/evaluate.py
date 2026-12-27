"""Offline comparison on labelled host-window records. Labels never enter scoring."""

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import mean
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score

from app.contracts.pipeline import RiskInput
from app.modules.risk.service import WEIGHTS, compute_risk, weighted_risk

SYSTEMS = ("rule", "ml", "hybrid")


@dataclass(frozen=True)
class Window:
    seed: int
    split: str
    host: str
    start: datetime
    episode: str | None
    latency: dict[str, float]
    inputs: list[RiskInput]

    @classmethod
    def parse(cls, raw: dict[str, Any]) -> Window:
        start = datetime.fromisoformat(raw["start"])
        if (
            not start.tzinfo
            or start.minute % 15
            or start.second
            or start.microsecond
            or raw["split"] not in ("validation", "test")
            or not raw["inputs"]
        ):
            raise ValueError("Expected a labelled clock-aligned window and at least one input")
        return cls(
            raw["seed"],
            raw["split"],
            raw["host"],
            start,
            raw["episode"],
            raw.get("latency", {}),
            [RiskInput.model_validate(x) for x in raw["inputs"]],
        )

    def score(self, system: str) -> float:
        def ablate(x: RiskInput) -> RiskInput:
            if system == "rule":
                return x.model_copy(update={"p": None})
            if system == "ml":
                return x.model_copy(
                    update={
                        "severity": None,
                        "rule_confidence": 0.0,
                        "rule_id": None,
                        "verified_relationships": 0,
                        "inferred_relationships": 0,
                    }
                )
            return x

        return max(compute_risk(ablate(x)).score for x in self.inputs)


def threshold(validation: list[Window], system: str) -> float:
    """Most permissive positive threshold satisfying the validation budget, including ties."""
    normal = sorted((row.score(system) for row in validation if row.episode is None), reverse=True)
    if not normal:
        raise ValueError("Validation needs benign windows")
    return round(normal[len(normal) // 100] + 0.1, 1)


def measure(rows: list[Window], system: str, cut: float) -> dict[str, float | None]:
    scores = [row.score(system) for row in rows]
    truth = [row.episode is not None for row in rows]
    positives = sum(truth)
    negatives = len(rows) - positives
    if not positives or not negatives:
        raise ValueError("Test needs positive and negative windows")
    episodes = {row.episode for row in rows if row.episode is not None}
    days = {(row.host, row.start.date()) for row in rows}
    delays: dict[str, float] = {}
    tp = fp = 0
    for row, score in zip(rows, scores, strict=True):
        if score < cut:
            continue
        if row.episode is None:
            fp += 1
        else:
            tp += 1
            delay = float(row.latency[system])
            if not np.isfinite(delay) or delay < 0:
                raise ValueError("Invalid latency")
            delays[row.episode] = min(delays.get(row.episode, delay), delay)
    precision = tp / max(1, tp + fp)
    recall = tp / positives
    return {
        "threshold": cut,
        "precision": precision,
        "recall": recall,
        "f1": 2 * tp / (positives + tp + fp),
        "fpr": fp / negatives,
        "fnr": 1 - recall,
        "false_alerts_per_host_day": fp / len(days),
        "episode_recall": len(delays) / len(episodes),
        "episode_miss_rate": 1 - len(delays) / len(episodes),
        "pr_auc": float(average_precision_score(truth, scores)),
        "latency_median": float(np.median(list(delays.values()))) if delays else None,
        "latency_p95": float(np.percentile(list(delays.values()), 95)) if delays else None,
    }


def sensitivity(rows: list[Window]) -> dict[str, int]:
    baseline = [(x, compute_risk(x).level) for row in rows for x in row.inputs]
    return {
        f"{name} x {factor}": sum(
            weighted_risk(x, WEIGHTS | {name: value * factor}).level != level
            for x, level in baseline
        )
        for name, value in WEIGHTS.items()
        for factor in (0.8, 1.2)
    }


def interval(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    samples = np.random.default_rng(42).choice(values, size=(2000, len(values))).mean(axis=1)
    low, high = np.percentile(samples, [2.5, 97.5])
    return {"mean": mean(values), "low95": float(low), "high95": float(high)}


def evaluate(rows: list[Window]) -> dict[str, Any]:
    grouped: dict[int, list[Window]] = defaultdict(list)
    keys = set()
    for row in rows:
        key = (row.seed, row.host, row.start)
        if key in keys:
            raise ValueError("Duplicate or overlapping validation and test windows")
        keys.add(key)
        grouped[row.seed].append(row)
    if len(grouped) < 5:
        raise ValueError("At least five independent seeds required")
    results: dict[str, Any] = {}
    for system in SYSTEMS:
        runs = []
        for group in grouped.values():
            validation = [row for row in group if row.split == "validation"]
            test = [row for row in group if row.split == "test"]
            if {r.episode for r in validation if r.episode} & {r.episode for r in test}:
                raise ValueError("An episode crosses the split")
            runs.append(measure(test, system, threshold(validation, system)))
        results[system] = {
            key: interval([value for run in runs if (value := run[key]) is not None])
            for key in runs[0]
        }
    results["band_changes"] = sensitivity([r for r in rows if r.split == "test"])
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("windows", type=Path)
    args = parser.parse_args()
    rows = [Window.parse(json.loads(line)) for line in args.windows.read_text().splitlines()]
    print(json.dumps(evaluate(rows), indent=2, allow_nan=False))
