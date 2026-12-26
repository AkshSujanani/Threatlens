from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import IPvAnyAddress

from app.contracts.enums import ModelState, RiskLevel, RuleState, Severity
from app.core.schemas import Page, PageParams, ResponseModel
from app.modules.alerts.schemas import AlertSummary


class HealthOut(ResponseModel):
    status: Literal["ok"]


class RiskLevelCount(ResponseModel):
    risk_level: RiskLevel
    count: int


class AlertTrendPoint(ResponseModel):
    hour_start: datetime
    count: int


class OverviewOut(ResponseModel):
    """Counts cover only what the caller may see."""

    open_alerts_by_risk_level: list[RiskLevelCount]  # all four levels, LOW to CRITICAL
    open_incidents: int
    devices_total: int
    devices_online: int
    recent_alerts: list[AlertSummary]  # newest 10
    alert_trend: list[AlertTrendPoint]  # alerts created per hour, last 24 hours, no gaps


class ModelInfoOut(ResponseModel):
    name: str
    version: str
    trained_at: datetime


class RuleStatusOut(ResponseModel):
    """`blind` when no active device can supply the events the rule needs."""

    rule_id: str
    title: str
    severity: Severity
    state: RuleState
    active_devices: int
    blind_devices: int


class QueueStatusOut(ResponseModel):
    queued: int
    running: int
    dead: int
    oldest_queued_seconds: int | None  # None when nothing is queued


class DetectionStatusOut(ResponseModel):
    model_state: ModelState  # `unavailable` is shown as "ML: not trained"
    model: ModelInfoOut | None
    rules: list[RuleStatusOut]
    queue: QueueStatusOut


class AuditLogEntryOut(ResponseModel):
    id: int
    at: datetime
    actor_type: str
    actor_id: str | None
    action: str
    target_type: str
    target_id: str | None
    outcome: str
    ip: IPvAnyAddress | None
    request_id: UUID | None
    detail: dict[str, Any]


class AuditLogPage(Page[AuditLogEntryOut]):
    pass


class AuditLogFilters(PageParams):
    pass
