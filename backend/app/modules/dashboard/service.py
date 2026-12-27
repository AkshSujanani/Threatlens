"""Overview, detection status and audit log. Read only."""

from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.enums import (
    AlertStatus,
    BatchStatus,
    DeviceStatus,
    ModelState,
    RiskLevel,
    RuleState,
)
from app.core.models import AuditLog
from app.core.pagination import decode_int_cursor, split_page
from app.core.security import CurrentUser
from app.modules.alerts.models import Alert
from app.modules.alerts.queries import select_alerts, to_summaries
from app.modules.dashboard.schemas import (
    AlertTrendPoint,
    AuditLogEntryOut,
    AuditLogFilters,
    AuditLogPage,
    DetectionStatusOut,
    ModelInfoOut,
    OverviewOut,
    QueueStatusOut,
    RiskLevelCount,
    RuleStatusOut,
)
from app.modules.detection.models import ModelVersion
from app.modules.devices.coverage import RULES, rule_coverage
from app.modules.devices.models import Device
from app.modules.devices.service import is_online, visible_to
from app.modules.incidents.models import Incident
from app.modules.incidents.queries import incident_visible_to
from app.modules.incidents.service import CLOSED_STATES
from app.modules.ingest.models import IngestBatch

RECENT_ALERTS = 10
TREND_HOURS = 24


def get_overview(db: Session, user: CurrentUser) -> OverviewOut:
    by_level = dict(
        db.execute(
            select(Alert.risk_level, func.count())
            .join(Device, Device.id == Alert.device_id)
            .where(visible_to(user), Alert.status != AlertStatus.CLOSED)
            .group_by(Alert.risk_level)
        ).all()
    )
    open_incidents = db.scalars(
        select(func.count())
        .select_from(Incident)
        .where(Incident.state.not_in(CLOSED_STATES), incident_visible_to(user))
    ).one()
    devices_total, devices_online = db.execute(
        select(func.count(), func.count().filter(is_online())).where(
            Device.status == DeviceStatus.ACTIVE, visible_to(user)
        )
    ).one()
    recent = db.execute(select_alerts(user).order_by(Alert.id.desc()).limit(RECENT_ALERTS)).all()
    return OverviewOut(
        open_alerts_by_risk_level=[
            RiskLevelCount(risk_level=level, count=by_level.get(level, 0)) for level in RiskLevel
        ],
        open_incidents=open_incidents,
        devices_total=devices_total,
        devices_online=devices_online,
        recent_alerts=to_summaries(recent),
        alert_trend=_alert_trend(db, user),
    )


def _alert_trend(db: Session, user: CurrentUser) -> list[AlertTrendPoint]:
    """The current hour and the 23 before it, in UTC. Hours without alerts are included."""
    this_hour = db.scalars(select(func.date_trunc("hour", func.now(), "UTC"))).one()
    first_hour = this_hour - timedelta(hours=TREND_HOURS - 1)
    hour = func.date_trunc("hour", Alert.created_at, "UTC")
    counts = dict(
        db.execute(
            select(hour, func.count())
            .join(Device, Device.id == Alert.device_id)
            .where(visible_to(user), Alert.created_at >= first_hour)
            .group_by(hour)
        ).all()
    )
    hours = [first_hour + timedelta(hours=offset) for offset in range(TREND_HOURS)]
    return [AlertTrendPoint(hour_start=start, count=counts.get(start, 0)) for start in hours]


def get_detection_status(db: Session) -> DetectionStatusOut:
    """The same for every role: it describes the service, and names no device."""
    model = db.scalars(
        select(ModelVersion)
        .where(ModelVersion.is_active)
        .order_by(ModelVersion.trained_at.desc())
        .limit(1)
    ).one_or_none()
    return DetectionStatusOut(
        model_state=model.state if model is not None else ModelState.UNAVAILABLE,
        model=ModelInfoOut.model_validate(model) if model is not None else None,
        rules=_rule_statuses(db),
        queue=_queue_status(db),
    )


def _rule_statuses(db: Session) -> list[RuleStatusOut]:
    reports = db.scalars(select(Device.agent_health).where(Device.status == DeviceStatus.ACTIVE))
    active: Counter[str] = Counter()
    devices = 0
    for health in reports:
        devices += 1
        active.update(
            item.rule.rule_id for item in rule_coverage(health) if item.state is RuleState.ACTIVE
        )
    return [
        RuleStatusOut(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            state=RuleState.ACTIVE if active[rule.rule_id] else RuleState.BLIND,
            active_devices=active[rule.rule_id],
            blind_devices=devices - active[rule.rule_id],
        )
        for rule in RULES
    ]


def _queue_status(db: Session) -> QueueStatusOut:
    counts = dict(
        db.execute(
            select(IngestBatch.status, func.count())
            .where(IngestBatch.status != BatchStatus.DONE)
            .group_by(IngestBatch.status)
        ).all()
    )
    oldest = db.scalar(
        select(func.extract("epoch", func.now() - func.min(IngestBatch.received_at))).where(
            IngestBatch.status == BatchStatus.QUEUED
        )
    )
    return QueueStatusOut(
        queued=counts.get(BatchStatus.QUEUED, 0),
        running=counts.get(BatchStatus.RUNNING, 0),
        dead=counts.get(BatchStatus.DEAD, 0),
        oldest_queued_seconds=max(0, int(oldest)) if oldest is not None else None,
    )


def list_audit_log(db: Session, filters: AuditLogFilters) -> AuditLogPage:
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(filters.limit + 1)
    if filters.cursor is not None:
        query = query.where(AuditLog.id < decode_int_cursor(filters.cursor))
    page, next_cursor = split_page(db.scalars(query).all(), filters.limit, lambda row: row.id)
    items = [AuditLogEntryOut.model_validate(row) for row in page]
    return AuditLogPage(items=items, next_cursor=next_cursor)
