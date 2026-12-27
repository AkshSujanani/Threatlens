"""Recoverable ML work is derived from completed events and pending alerts."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import groupby
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, BatchStatus, FindingSource, Severity
from app.contracts.events import Event
from app.contracts.pipeline import NO_ENTITY, DeviceContext, FindingDraft
from app.models import (
    Alert,
    AlertFinding,
    Device,
    Finding,
    IngestBatch,
    MlWindow,
    ModelVersion,
    StoredEvent,
)
from app.modules.detection.features import LOOKBACK, WINDOW, Activity, aligned, summarize
from app.modules.detection.ml_scorer import NAME, Score, deviations, gate, load_model, score_window
from app.modules.detection.pipeline import PlatformServices, detect, publish
from app.modules.risk.service import ML_CONF


def _ml_finding(
    db: Session,
    services: PlatformServices,
    device: DeviceContext,
    window: MlWindow,
    model: ModelVersion,
    score: Score,
    details: list[dict[str, Any]],
    ids: tuple[int, ...],
) -> None:
    previous = db.scalars(
        select(MlWindow.p)
        .where(
            MlWindow.device_id == device.id,
            MlWindow.model_version_id == model.id,
            MlWindow.window_start < window.window_start,
        )
        .order_by(MlWindow.window_start.desc())
        .limit(2)
    )
    ranks = [p or 0.0 for p in previous] + [score.p or 0.0]
    if not gate(ranks, sum(f["outside_usual_range"] for f in details)):
        return
    start = window.window_start.astimezone(UTC)
    draft = FindingDraft(
        source=FindingSource.ML,
        rule_id=None,
        model_version_id=model.id,
        device_id=device.id,
        entity=NO_ENTITY,
        trigger_event_id=start.isoformat(),
        severity=Severity.INFORMATIONAL,
        confidence=ML_CONF[score.status],
        anomaly_score=score.p,
        title="Unusual host activity in repeated windows",
        evidence={"features": details[:3], "window_start": start.isoformat(), "p": score.p},
        attack_techniques=(),
        first_seen=start,
        last_seen=window.window_end - timedelta.resolution,
        event_pks=ids,
    )
    detect(db, services, device, draft, score.status)


def _windows(
    db: Session, device: DeviceContext, starts: list[datetime]
) -> Iterator[tuple[datetime, dict[str, float], tuple[int, ...]]]:
    """Stream each device's lookback once, retaining only last-seen times for novelty."""
    query = (
        select(StoredEvent.id, StoredEvent.payload, StoredEvent.occurred_at)
        .join(IngestBatch)
        .where(
            IngestBatch.status == BatchStatus.DONE,
            StoredEvent.device_id == device.id,
            StoredEvent.occurred_at >= starts[0] - LOOKBACK,
            StoredEvent.occurred_at < starts[-1] + WINDOW,
        )
        .order_by(StoredEvent.occurred_at, StoredEvent.id)
        .execution_options(yield_per=1000)
    )
    wanted = set(starts)
    sources: dict[str, datetime] = {}
    paths: dict[str, datetime] = {}
    destinations: dict[str, datetime] = {}
    for at, records in groupby(db.execute(query), lambda row: aligned(row.occurred_at)):
        current = Activity()
        ids = []
        for record in records:
            current.add(Event.model_validate(record.payload))
            ids.append(record.id)
        if at in wanted:

            def seen(
                values: set[str], dates: dict[str, datetime], cutoff: datetime = at - LOOKBACK
            ) -> set[str]:
                return {v for v in values if v in dates and dates[v] >= cutoff}

            history = Activity(
                sources=seen(current.sources, sources),
                paths=seen(current.paths, paths),
                destinations=seen(current.destinations, destinations),
            )
            yield at, summarize(current, history, at, device.utc_offset_minutes), tuple(ids)
        sources.update(dict.fromkeys(current.sources, at))
        paths.update(dict.fromkeys(current.paths, at))
        destinations.update(dict.fromkeys(current.destinations, at))


def _close(
    db: Session,
    services: PlatformServices,
    device: DeviceContext,
    start: datetime,
    features: dict[str, float],
    ids: tuple[int, ...],
    model: ModelVersion | None,
    forest: Any,
) -> None:
    end = start + WINDOW
    score = score_window(forest, model, features)
    window = db.scalar(
        select(MlWindow).where(MlWindow.device_id == device.id, MlWindow.window_start == start)
    )
    if not window:
        window = MlWindow(device_id=device.id, window_start=start, window_end=end)
        db.add(window)
    details = deviations(features, model) if model and score.p is not None else []
    # Keep the bounds with each observation so alert explanations survive retraining.
    window.features = (
        {f["name"]: {k: f[k] for k in ("value", "usual_low", "usual_high")} for f in details}
        if details
        else features
    )
    window.created_at = func.now()
    window.p = score.p
    window.raw_score = score.raw
    window.model_version_id = model.id if model and score.p is not None else None
    db.flush()
    alerts = db.scalars(
        select(Alert)
        .where(
            Alert.device_id == device.id,
            Alert.rule_id.is_not(None),
            Alert.status != AlertStatus.CLOSED,
            Alert.last_seen >= start,
            Alert.last_seen < end,
        )
        .with_for_update()
    )
    for alert in alerts:
        latest = db.scalar(
            select(Finding)
            .join(AlertFinding)
            .where(AlertFinding.alert_id == alert.id)
            .order_by(Finding.last_seen.desc(), Finding.id.desc())
            .limit(1)
        )
        if latest:
            publish(db, services, device, latest, score.status, score.p, rescore=alert)
    if model and score.p is not None:
        _ml_finding(db, services, device, window, model, score, details, ids)


def close_windows(db: Session, services: PlatformServices, now: datetime) -> int:
    # Historical replays may straddle batches. Refresh a completed window on late arrival.
    start = func.date_bin(WINDOW, StoredEvent.occurred_at, datetime(2000, 1, 1, tzinfo=UTC))
    pending = (
        select(StoredEvent.device_id, start.label("start"))
        .join(IngestBatch)
        .outerjoin(
            MlWindow,
            (MlWindow.device_id == StoredEvent.device_id) & (MlWindow.window_start == start),
        )
        .where(
            IngestBatch.status != BatchStatus.DEAD,
            StoredEvent.occurred_at < aligned(now),
        )
        .group_by(StoredEvent.device_id, start, MlWindow.created_at)
        .having(
            func.bool_and(IngestBatch.status == BatchStatus.DONE),
            MlWindow.created_at.is_(None)
            | (func.max(StoredEvent.received_at) > MlWindow.created_at),
        )
        .order_by(start, StoredEvent.device_id)
        .limit(96)
    )
    work = db.execute(pending).all()
    if not work:
        return 0
    model = db.scalar(select(ModelVersion).where(ModelVersion.is_active, ModelVersion.name == NAME))
    forest = load_model(model)
    for device_id, rows in groupby(
        sorted(work, key=lambda row: row.device_id), lambda row: row.device_id
    ):
        device = DeviceContext.model_validate(db.get(Device, device_id), from_attributes=True)
        for at, features, ids in _windows(db, device, [row.start for row in rows]):
            _close(db, services, device, at, features, ids, model, forest)
    return len(work)
