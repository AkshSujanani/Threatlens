"""The seam between the worker, detection, risk, alerts and incidents. Frozen in Phase 0.

The worker handles one batch in one transaction:

    enrich -> evaluate_rules -> compute_risk -> record_finding -> raise_or_update_alert
           -> promote_if_needed -> commit

**No function here commits or rolls back.** Each one that takes `db` works inside the caller's
transaction (it may flush), so a crash leaves nothing half done and a retry is safe.
`evaluate_rules` and `compute_risk` are pure and never touch the database.

The implementations live in these modules, and tests/test_pipeline_contract.py checks each one
against its protocol below:

    enrich                 app.modules.events.service
    evaluate_rules         app.modules.detection.service
    record_finding         app.modules.detection.service
    compute_risk           app.modules.risk.service
    raise_or_update_alert  app.modules.alerts.service
    promote_if_needed      app.modules.incidents.service
    write_audit            app.core.audit
"""

from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.contracts.enums import (
    ConfirmedControl,
    Criticality,
    DeviceKind,
    Exposure,
    FindingSource,
    MlStatus,
    Platform,
    RiskLevel,
    Severity,
)
from app.contracts.events import Event
from app.modules.alerts.models import Alert
from app.modules.detection.models import Finding
from app.modules.incidents.models import Incident

RISK_VERSION = "1"
NO_ENTITY = "-"  # main entity of a rule that has none, such as TL-LOG-001
ML_DETECTOR = "ML"  # stands in for the rule ID in the keys of an ML-only finding


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# Keys (R20)


def make_group_key(rule_id: str | None, device_id: UUID, entity: str) -> str:
    """alerts.group_key: repeats with the same key join the alert that is not closed."""
    return f"{rule_id or ML_DETECTOR}:{device_id}:{entity}"


def make_dedup_key(rule_id: str | None, device_id: UUID, entity: str, trigger_event_id: str) -> str:
    """findings.dedup_key: a worker retry produces the same key and writes nothing new."""
    return f"{make_group_key(rule_id, device_id, entity)}:{trigger_event_id}"


# Events


class DeviceContext(Dto):
    """What rules see as `device.*`, plus the context the risk formula needs."""

    id: UUID
    hostname: str
    platform: Platform
    kind: DeviceKind
    criticality: Criticality
    exposure: Exposure
    confirmed_controls: tuple[ConfirmedControl, ...]
    utc_offset_minutes: int | None


class EnrichedEvent(Dto):
    """A stored event joined with its device. Detectors must not read `event.synthetic` (R27)."""

    id: int  # events.id
    received_at: datetime
    device: DeviceContext
    event: Event


@dataclass(slots=True)
class CorrelationHit:
    occurred_at: datetime
    event_pk: int  # events.id
    event_id: UUID
    value: str | None = None  # the distinct value for value_count rules


@dataclass
class CorrelationState:
    """In-memory correlation state. One worker owns it, and `evaluate_rules` updates it.

    After a restart or a rolled-back batch, rebuild it from the last 30 minutes of event time
    (R23). The detection module may subclass it to add private bookkeeping.
    """

    # Latest occurred_at per device, capped at received_at + 5 minutes
    watermarks: dict[UUID, datetime] = field(default_factory=dict)
    # Recent hits per (rule_id, group key)
    hits: dict[tuple[str, str], list[CorrelationHit]] = field(default_factory=dict)
    # Last install per (device, service name, path), so 7045 + 4697 within 60 s count once
    service_installs: dict[tuple[UUID, str, str], datetime] = field(default_factory=dict)


# Findings


class FindingDraft(Dto):
    source: FindingSource
    rule_id: str | None  # set exactly when source is "rule"
    model_version_id: UUID | None  # set exactly when source is "ml"
    device_id: UUID
    entity: str  # NO_ENTITY when the rule has none
    trigger_event_id: str  # event UUID, or the window start for an ML finding
    severity: Severity  # "informational" for an ML finding
    confidence: float = Field(ge=0, le=1)
    anomaly_score: float | None  # p, for an ML finding
    title: str
    evidence: dict[str, Any]  # JSON-safe
    attack_techniques: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    event_pks: tuple[int, ...]  # events.id of the evidence, linked through finding_events

    @property
    def group_key(self) -> str:
        return make_group_key(self.rule_id, self.device_id, self.entity)

    @property
    def dedup_key(self) -> str:
        return make_dedup_key(self.rule_id, self.device_id, self.entity, self.trigger_event_id)


# Risk


class RiskInput(Dto):
    rule_id: str | None  # confirmed controls reduce TL-AUTH-* risk only (R30)
    severity: Severity | None  # None for ML-only: no rule evidence
    rule_confidence: float = Field(ge=0, le=1)  # 0 for ML-only
    p: float | None = Field(ge=0, le=1)  # None until a model has scored the window
    ml_status: MlStatus  # ml_conf: ready 0.8, provisional 0.5, otherwise 0
    verified_relationships: int = Field(ge=0)  # distinct related findings, not repeats
    inferred_relationships: int = Field(ge=0)
    criticality: Criticality
    exposure: Exposure
    confirmed_controls: tuple[ConfirmedControl, ...]


class RiskBreakdown(Dto):
    """Unrounded points. They add up to the unrounded score."""

    rule: float
    anomaly: float
    relationships: float
    context: float
    mitigation: float  # zero or negative


class RiskResult(Dto):
    risk_version: str
    score: float = Field(ge=0, le=100)  # rounded to one decimal *before* banding (R28)
    level: RiskLevel
    breakdown: RiskBreakdown
    inputs: RiskInput  # also carries ml_status to the alert

    def factors(self) -> dict[str, Any]:
        """The JSON stored in risk_scores.factors for an alert."""
        return self.model_dump(mode="json", include={"inputs", "breakdown"})


# Audit


class AuditActor(Dto):
    type: Literal["user", "agent", "system", "cli", "anonymous"]
    id: str | None  # user ID or credential ID; never an email address or a token
    ip: IPv4Address | IPv6Address | None
    request_id: UUID | None


class AuditTarget(Dto):
    type: str  # for example "alert", "device", "session"
    id: str | None


# The seven signatures


class Enrich(Protocol):
    """Load a claimed batch's events, oldest first, with their device."""

    def __call__(self, db: Session, batch_id: int) -> list[EnrichedEvent]: ...


class EvaluateRules(Protocol):
    """Pure: run every rule and return findings to record. Only `state` is changed."""

    def __call__(
        self, events: list[EnrichedEvent], state: CorrelationState
    ) -> list[FindingDraft]: ...


class ComputeRisk(Protocol):
    """Pure: the versioned risk formula."""

    def __call__(self, x: RiskInput) -> RiskResult: ...


class RecordFinding(Protocol):
    """Insert the finding and its event links, or return the row that has the same dedup_key."""

    def __call__(self, db: Session, draft: FindingDraft) -> Finding: ...


class RaiseOrUpdateAlert(Protocol):
    """Group the finding into the open alert for its key, or open one (R20, R21).

    A hit suppressed within 60 minutes of closing returns the closed alert.
    """

    def __call__(self, db: Session, finding: Finding, risk: RiskResult) -> Alert: ...


class PromoteIfNeeded(Protocol):
    """Open or join an incident when the promotion rules are met, else return None."""

    def __call__(self, db: Session, alert: Alert) -> Incident | None: ...


class WriteAudit(Protocol):
    """Add an audit row in the caller's transaction, so it commits only with the change."""

    def __call__(
        self,
        db: Session,
        actor: AuditActor,
        action: str,
        target: AuditTarget,
        outcome: str,
        detail: dict[str, Any],
    ) -> None: ...
