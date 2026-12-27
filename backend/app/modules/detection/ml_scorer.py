"""Global Isolation Forest with held-out calibration. No labels enter inference."""

import logging
import platform
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

import numpy as np
import skops.io as sio  # type: ignore[import-untyped]
from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]

from app.contracts.enums import MlStatus, ModelState
from app.models import ModelVersion
from app.modules.detection.features import FEATURES, vector

NAME = "host-activity"
SCHEMA = {"version": 1, "features": list(FEATURES), "minutes": 15}
VERSIONS = {k: version(k) for k in ("numpy", "scikit-learn", "skops", "scipy")} | {
    "python": platform.python_version()
}


def rank(calibration: list[float], raw: float) -> float:
    return float(np.searchsorted(calibration, raw, side="right")) / (len(calibration) + 1)


def gate(ranks: list[float], outside: int) -> bool:
    return outside >= 2 and sum(p >= 0.99 for p in ranks[-3:]) >= 2


def fit(
    samples: list[tuple[datetime, dict[str, float]]],
    synthetic: bool,
    directory: Path,
    seed: int = 42,
) -> ModelVersion:
    if len(samples) < 2:
        raise ValueError("Need separate fit and calibration windows")
    ordered = sorted(samples, key=lambda row: row[0])
    split = int(0.7 * len(ordered))
    matrix = np.asarray([vector(row) for _, row in ordered])
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=seed)
    model.fit(matrix[:split])
    calibration = sorted((-model.score_samples(matrix[split:])).tolist())
    days = len({at.date() for at, _ in ordered})
    ready = not synthetic and len(samples) >= 400 and len(calibration) >= 100 and days >= 3
    ranges = {}
    for name in FEATURES:
        column = np.asarray([row[name] for _, row in ordered[:split]])
        low, q1, median, q3, high = np.percentile(column, [0, 25, 50, 75, 100])
        scale = max(1.4826 * np.median(np.abs(column - median)), (q3 - q1) / 1.349, 1e-6)
        ranges[name] = [float(v) for v in (low, high, median, scale)]
    key = uuid4().hex
    directory.mkdir(parents=True, exist_ok=True)
    path = directory.resolve() / f"{key}.skops"
    blob = sio.dumps(model)
    path.write_bytes(blob)
    return ModelVersion(
        name=NAME,
        version=key,
        algorithm="IsolationForest",
        state=ModelState.READY if ready else ModelState.PROVISIONAL,
        feature_schema=SCHEMA.copy(),
        params={
            "seed": seed,
            "versions": VERSIONS.copy(),
            "synthetic": synthetic,
            "start": ordered[0][0].isoformat(),
            "end": ordered[-1][0].isoformat(),
            "n_estimators": 200,
            "contamination": "auto",
        },
        metrics={
            "samples": len(samples),
            "train": split,
            "calibration": len(calibration),
            "days": days,
            "ranges": ranges,
        },
        calibration=calibration,
        artifact_path=str(path),
        artifact_sha256=sha256(blob).hexdigest(),
        sklearn_version=VERSIONS["scikit-learn"],
        trained_at=datetime.now(UTC),
        is_active=True,
    )


def deviations(features: dict[str, float], version: ModelVersion) -> list[dict[str, Any]]:
    ranked = []
    for name in FEATURES:
        low, high, median, scale = version.metrics["ranges"][name]
        value = features[name]
        z = abs(value - median) / scale
        ranked.append(
            (
                z,
                {
                    "name": name,
                    "value": value,
                    "usual_low": max(low, median - 3 * scale),
                    "usual_high": min(high, median + 3 * scale),
                    "outside_usual_range": z > 3 or not low <= value <= high,
                },
            )
        )
    return [item for _, item in sorted(ranked, key=lambda pair: pair[0], reverse=True)]


@dataclass(frozen=True)
class Score:
    status: MlStatus = MlStatus.UNAVAILABLE
    raw: float | None = None
    p: float | None = None


def load_model(row: ModelVersion | None) -> IsolationForest | None:
    if row is None or row.state == ModelState.UNAVAILABLE:
        return None
    try:
        if (
            row.feature_schema != SCHEMA
            or row.params["versions"] != VERSIONS
            or row.sklearn_version != VERSIONS["scikit-learn"]
            or not row.calibration
            or row.calibration != sorted(row.calibration)
            or not np.isfinite(row.calibration).all()
        ):
            return None
        deviations(dict.fromkeys(FEATURES, 0.0), row)
        blob = Path(row.artifact_path).read_bytes()
        if sha256(blob).hexdigest() != row.artifact_sha256:
            return None
        model = sio.loads(blob, trusted=["sklearn.tree._tree.Tree"])
        if isinstance(model, IsolationForest) and model.n_features_in_ == len(FEATURES):
            return model
    except Exception:
        logging.getLogger(__name__).warning("Model unavailable for version %s", row.id)
    return None


def score_window(
    model: IsolationForest | None, row: ModelVersion | None, features: dict[str, float]
) -> Score:
    if model is None or row is None:
        return Score()
    raw = -float(model.score_samples([vector(features)])[0])
    return Score(MlStatus(row.state.value), raw, rank(row.calibration, raw))
