"""Manual training hook for the platform CLI. The caller owns the transaction."""

from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.contracts.enums import DeviceKind, Severity, Verdict
from app.models import Alert, AlertFinding, Device, Finding, MlWindow, ModelVersion
from app.modules.detection.features import aligned
from app.modules.detection.ml_scorer import NAME, fit, load_model


def observations(window: MlWindow) -> dict[str, float]:
    """Ignore any previous model's explanation bounds when fitting a new one."""
    return {k: float(v["value"] if isinstance(v, dict) else v) for k, v in window.features.items()}


def train_model(
    db: Session, directory: Path, *, synthetic: bool = False, seed: int = 42
) -> ModelVersion:
    """Choose exactly one population. R6 makes device kind authoritative for synthetic."""
    excluded = set(
        db.execute(
            select(Finding.device_id, Finding.last_seen)
            .join(AlertFinding)
            .join(Alert, Alert.id == AlertFinding.alert_id)
            .where(
                Finding.rule_id.is_not(None),
                Finding.severity.in_([Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]),
                Alert.verdict.is_distinct_from(Verdict.FALSE_POSITIVE),
            )
        )
    )
    blocked = {(device_id, aligned(at)) for device_id, at in excluded}
    kind = DeviceKind.SIMULATOR if synthetic else DeviceKind.ENDPOINT
    windows = db.scalars(
        select(MlWindow)
        .join(Device)
        .where(Device.kind == kind)
        .order_by(MlWindow.window_start, MlWindow.device_id)
    ).all()
    samples = [
        (w.window_start, observations(w))
        for w in windows
        if (w.device_id, w.window_start) not in blocked
    ]
    model = fit(samples, synthetic, directory, seed)
    model.metrics["excluded"] = len(windows) - len(samples)
    if load_model(model) is None:
        raise ValueError("Could not verify the trained model")
    db.execute(
        update(ModelVersion)
        .where(ModelVersion.name == NAME, ModelVersion.is_active)
        .values(is_active=False)
    )
    db.add(model)
    db.flush()
    return model
