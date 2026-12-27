"""Read side of alerts. Every query filters on the devices that the caller may see."""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import Row, Select, and_, or_, select
from sqlalchemy.orm import Session, aliased

from app.contracts.enums import DeviceKind, MlStatus, RiskSubject
from app.contracts.pipeline import RISK_VERSION
from app.core.errors import ApiError
from app.core.pagination import decode_uuid_cursor, split_page
from app.core.permissions import Permission, has_permission
from app.core.security import CurrentUser
from app.modules.alerts.models import Alert, AlertFinding, AlertRelationship
from app.modules.alerts.risk_history import latest_risk_score
from app.modules.alerts.schemas import (
    AlertDetail,
    AlertFilters,
    AlertPage,
    AlertRelationshipOut,
    AlertSummary,
    FindingOut,
    MlExplanationOut,
    MlFeatureOut,
    RiskBreakdownOut,
)
from app.modules.detection.models import Finding, FindingEvent, MlWindow, ModelVersion
from app.modules.devices.models import Device
from app.modules.devices.service import visible_to
from app.modules.events.models import StoredEvent
from app.modules.events.schemas import EventOut
from app.modules.incidents.models import Incident

MAX_EVIDENCE_EVENTS = 100

log = structlog.get_logger()

# alert, hostname, device kind, incident number
type AlertRow = Row[Alert, str, DeviceKind, int]


def select_alerts(user: CurrentUser) -> Select[Alert, str, DeviceKind, int]:
    return (
        select(Alert, Device.hostname, Device.kind, Incident.number)
        .join(Device, Device.id == Alert.device_id)
        .outerjoin(Incident, Incident.id == Alert.incident_id)
        .where(visible_to(user))
    )


def _summary_fields(row: AlertRow) -> dict[str, Any]:
    alert, hostname, kind, incident_number = row
    joined = {"device_hostname", "synthetic", "incident_number"}
    return {
        **{name: getattr(alert, name) for name in AlertSummary.model_fields.keys() - joined},
        "device_hostname": hostname,
        "synthetic": kind is DeviceKind.SIMULATOR,
        "incident_number": incident_number,
    }


def to_summaries(rows: Iterable[AlertRow]) -> list[AlertSummary]:
    return [AlertSummary(**_summary_fields(row)) for row in rows]


def list_alerts(db: Session, user: CurrentUser, filters: AlertFilters) -> AlertPage:
    query = select_alerts(user)
    for column, value in (
        (Alert.status, filters.status),
        (Alert.severity, filters.severity),
        (Alert.risk_level, filters.risk_level),
        (Alert.device_id, filters.device_id),
    ):
        if value is not None:
            query = query.where(column == value)
    if filters.cursor is not None:
        query = query.where(Alert.id < decode_uuid_cursor(filters.cursor))
    rows = db.execute(query.order_by(Alert.id.desc()).limit(filters.limit + 1)).all()
    page, next_cursor = split_page(rows, filters.limit, lambda row: row[0].id)
    return AlertPage(items=to_summaries(page), next_cursor=next_cursor)


def get_alert(db: Session, user: CurrentUser, alert_id: UUID) -> AlertDetail:
    row = db.execute(select_alerts(user).where(Alert.id == alert_id)).one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "Alert not found")
    alert, hostname = row[0], row[1]
    raw_allowed = has_permission(user, Permission.EVENT_READ)
    findings = db.scalars(
        select(Finding)
        .join(AlertFinding, AlertFinding.finding_id == Finding.id)
        .where(AlertFinding.alert_id == alert.id)
        .order_by(Finding.id.desc())
        .limit(MAX_EVIDENCE_EVENTS)
    ).all()
    risk_version, breakdown = _risk_breakdown(db, alert)
    return AlertDetail(
        **_summary_fields(row),
        explanation=explain(alert, hostname, findings),
        risk_version=risk_version,
        risk_breakdown=breakdown,
        findings=[
            FindingOut.model_validate(finding).model_copy(
                update={} if raw_allowed else {"evidence": None}
            )
            for finding in findings
        ],
        ml=_ml_explanation(db, alert),
        relationships=_relationships(db, user, alert, raw_allowed),
        evidence_events=_evidence_events(db, alert, hostname) if raw_allowed else None,
        note=alert.note,
        closed_at=alert.closed_at,
    )


def _risk_breakdown(db: Session, alert: Alert) -> tuple[str, RiskBreakdownOut]:
    latest = latest_risk_score(db, RiskSubject.ALERT, alert.id)
    if latest is None:
        # raise_or_update_alert always writes one. Zeros are visibly wrong but keep the page up.
        log.error("alert_without_risk_score", alert_id=str(alert.id))
        zeros = RiskBreakdownOut(rule=0, anomaly=0, relationships=0, context=0, mitigation=0)
        return RISK_VERSION, zeros
    return latest.risk_version, RiskBreakdownOut.model_validate(latest.factors["breakdown"])


def _evidence_events(db: Session, alert: Alert, hostname: str) -> list[EventOut]:
    linked = (
        select(FindingEvent.event_id)
        .join(AlertFinding, AlertFinding.finding_id == FindingEvent.finding_id)
        .where(AlertFinding.alert_id == alert.id)
    )
    events = db.scalars(
        select(StoredEvent)
        .where(StoredEvent.id.in_(linked))
        .order_by(StoredEvent.occurred_at.desc(), StoredEvent.id.desc())
        .limit(MAX_EVIDENCE_EVENTS)
    )
    columns = EventOut.model_fields.keys() - {"device_hostname"}
    return [
        EventOut(device_hostname=hostname, **{name: getattr(event, name) for name in columns})
        for event in events
    ]


def _relationships(
    db: Session, user: CurrentUser, alert: Alert, raw_allowed: bool
) -> list[AlertRelationshipOut]:
    # An inferred relationship can cross devices, so the other alert is filtered as well.
    other = aliased(Alert)
    rows = db.execute(
        select(AlertRelationship, other.title)
        .join(
            other,
            or_(
                and_(
                    AlertRelationship.from_alert_id == alert.id,
                    other.id == AlertRelationship.to_alert_id,
                ),
                and_(
                    AlertRelationship.to_alert_id == alert.id,
                    other.id == AlertRelationship.from_alert_id,
                ),
            ),
        )
        .join(Device, Device.id == other.device_id)
        .where(visible_to(user))
        .order_by(AlertRelationship.id)
    )
    return [
        AlertRelationshipOut(
            id=link.id,
            from_alert_id=link.from_alert_id,
            to_alert_id=link.to_alert_id,
            related_alert_title=title,
            type=link.type,
            basis=link.basis,
            evidence_event_ids=link.evidence_event_ids if raw_allowed else [],
            created_by_rule=link.created_by_rule,
        )
        for link, title in rows
    ]


def _ml_explanation(db: Session, alert: Alert) -> MlExplanationOut | None:
    """The newest scored window that overlaps the alert."""
    row = db.execute(
        select(MlWindow, ModelVersion.version)
        .join(ModelVersion, ModelVersion.id == MlWindow.model_version_id)
        .where(
            MlWindow.device_id == alert.device_id,
            MlWindow.window_start <= alert.last_seen,
            MlWindow.window_end > alert.first_seen,
            MlWindow.p.is_not(None),
            MlWindow.raw_score.is_not(None),
        )
        .order_by(MlWindow.window_start.desc())
        .limit(1)
    ).one_or_none()
    if row is None:
        return None
    window, version = row
    assert window.raw_score is not None and window.p is not None  # noqa: S101 - filtered above
    return MlExplanationOut(
        window_start=window.window_start,
        window_end=window.window_end,
        raw_score=window.raw_score,
        p=window.p,
        model_version=version,
        features=[_ml_feature(name, value) for name, value in window.features.items()],
    )


def _ml_feature(name: str, stored: float | Mapping[str, Any]) -> MlFeatureOut:
    """`ml_windows.features` holds a number, or `{value, usual_low, usual_high}`, per feature."""
    if not isinstance(stored, Mapping):
        return MlFeatureOut(
            name=name, value=stored, usual_low=None, usual_high=None, outside_usual_range=False
        )
    value, low, high = stored["value"], stored.get("usual_low"), stored.get("usual_high")
    outside = (low is not None and value < low) or (high is not None and value > high)
    return MlFeatureOut(
        name=name, value=value, usual_low=low, usual_high=high, outside_usual_range=outside
    )


_ML_SENTENCES = {
    MlStatus.PENDING: "The anomaly score is added when the 15-minute window closes.",
    MlStatus.UNAVAILABLE: "No anomaly model was available, so only the rule counts.",
    MlStatus.PROVISIONAL: "The anomaly model is provisional, so it counts for less.",
    MlStatus.READY: "The anomaly model supports the score.",
}


def explain(alert: Alert, hostname: str, findings: Sequence[Finding]) -> str:
    """A fixed template, so the text never claims more than the stored evidence."""
    count = f"{alert.event_count} event{'' if alert.event_count == 1 else 's'}"
    sentences = [f"{alert.title} on {hostname}, from {count}."]
    if alert.rule_id is not None and findings:
        latest = findings[0]
        techniques = ", ".join(latest.attack_techniques)
        sentences.append(
            f"Rule {alert.rule_id} matched with {alert.severity.value} severity and "
            f"{latest.confidence:.0%} confidence"
            + (f" (ATT&CK {techniques})." if techniques else ".")
        )
    elif alert.rule_id is None:
        sentences.append("No rule matched. The anomaly model ranked this activity as unusual.")
    if alert.rule_id is not None:
        sentences.append(_ML_SENTENCES[alert.ml_status])
    sentences.append(f"The risk is {alert.risk_level.value} at {alert.risk_score:.1f} of 100.")
    return " ".join(sentences)
