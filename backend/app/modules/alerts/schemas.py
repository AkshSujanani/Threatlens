from datetime import datetime
from typing import Any, Self
from uuid import UUID

from pydantic import model_validator

from app.contracts.enums import (
    AlertStatus,
    FindingSource,
    MlStatus,
    RelationshipType,
    RiskLevel,
    Severity,
    Verdict,
)
from app.core.schemas import Note, Page, PageParams, RequestModel, ResponseModel, RiskScoreValue
from app.modules.events.schemas import EventOut


class AlertSummary(ResponseModel):
    """`severity` comes from the rule and `risk_level` from the score. They often differ (R28)."""

    id: UUID
    title: str
    device_id: UUID
    device_hostname: str
    synthetic: bool  # raised on a simulator device
    rule_id: str | None  # None for an ML-only alert
    severity: Severity
    risk_score: RiskScoreValue
    risk_level: RiskLevel
    ml_status: MlStatus
    status: AlertStatus
    verdict: Verdict | None
    event_count: int
    suppressed_count: int
    incident_id: UUID | None
    incident_number: int | None
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class AlertPage(Page[AlertSummary]):
    pass


class AlertFilters(PageParams):
    status: AlertStatus | None = None
    severity: Severity | None = None
    risk_level: RiskLevel | None = None
    device_id: UUID | None = None


class RiskBreakdownOut(ResponseModel):
    """Points. The five parts add up to `risk_score`, apart from rounding."""

    rule: float
    anomaly: float
    relationships: float
    context: float
    mitigation: float


class FindingOut(ResponseModel):
    id: int
    source: FindingSource
    rule_id: str | None
    title: str
    severity: Severity
    confidence: float
    attack_techniques: list[str]
    event_count: int
    first_seen: datetime
    last_seen: datetime
    evidence: dict[str, Any] | None  # None without `event:read`


class MlFeatureOut(ResponseModel):
    name: str
    value: float
    usual_low: float | None
    usual_high: float | None
    outside_usual_range: bool


class MlExplanationOut(ResponseModel):
    window_start: datetime
    window_end: datetime
    raw_score: float
    p: float  # rank among normal windows, not a probability of attack
    model_version: str
    features: list[MlFeatureOut]


class AlertRelationshipOut(ResponseModel):
    id: int
    from_alert_id: UUID
    to_alert_id: UUID
    related_alert_title: str  # the alert that is not being viewed
    type: RelationshipType
    basis: str
    evidence_event_ids: list[int]
    created_by_rule: str | None


class AlertDetail(AlertSummary):
    explanation: str
    risk_version: str
    risk_breakdown: RiskBreakdownOut
    findings: list[FindingOut]
    ml: MlExplanationOut | None  # None until a model has scored the window
    relationships: list[AlertRelationshipOut]
    evidence_events: list[EventOut] | None  # newest 100; None without `event:read`
    note: str | None
    closed_at: datetime | None


class AlertUpdate(RequestModel):
    status: AlertStatus
    verdict: Verdict | None = None
    note: Note | None = None

    @model_validator(mode="after")
    def _check_verdict(self) -> Self:
        if (self.status is AlertStatus.CLOSED) != (self.verdict is not None):
            raise ValueError("verdict is required to close an alert and not allowed otherwise")
        return self
