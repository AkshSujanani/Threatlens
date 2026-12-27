"""The only calls from detection into the platform alert and incident lifecycle."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, MlStatus, RelationshipType
from app.contracts.pipeline import (
    DeviceContext,
    FindingDraft,
    PromoteIfNeeded,
    RaiseOrUpdateAlert,
    RiskInput,
    RiskResult,
    make_group_key,
)
from app.models import Alert, AlertFinding, AlertRelationship, Finding, MlWindow
from app.modules.alerts.service import raise_or_update_alert
from app.modules.detection.features import aligned
from app.modules.detection.relationships import connect, related
from app.modules.detection.service import record_finding
from app.modules.incidents.service import promote_if_needed
from app.modules.risk.history import append_alert, append_device, append_incident
from app.modules.risk.service import compute_risk


@dataclass(frozen=True)
class PlatformServices:
    raise_alert: RaiseOrUpdateAlert = raise_or_update_alert
    promote: PromoteIfNeeded = promote_if_needed


def _risk(
    finding: Finding,
    device: DeviceContext,
    links: dict[UUID, RelationshipType],
    status: MlStatus,
    p: float | None,
) -> RiskResult:
    verified = sum(t == RelationshipType.VERIFIED for t in links.values())
    return compute_risk(
        RiskInput(
            rule_id=finding.rule_id,
            severity=finding.severity if finding.rule_id else None,
            rule_confidence=finding.confidence if finding.rule_id else 0,
            ml_status=status,
            p=p,
            verified_relationships=verified,
            inferred_relationships=len(links) - verified,
            criticality=device.criticality,
            exposure=device.exposure,
            confirmed_controls=device.confirmed_controls,
        )
    )


def _existing(db: Session, alert_id: UUID) -> dict[UUID, RelationshipType]:
    links: dict[UUID, RelationshipType] = {}
    for edge in db.scalars(
        select(AlertRelationship).where(
            (AlertRelationship.from_alert_id == alert_id)
            | (AlertRelationship.to_alert_id == alert_id)
        )
    ):
        other = edge.to_alert_id if edge.from_alert_id == alert_id else edge.from_alert_id
        if links.get(other) != RelationshipType.VERIFIED:
            links[other] = edge.type
    return links


def publish(
    db: Session,
    services: PlatformServices,
    device: DeviceContext,
    finding: Finding,
    status: MlStatus,
    p: float | None,
    *,
    rescore: Alert | None = None,
) -> None:
    group = make_group_key(finding.rule_id, device.id, finding.entity)
    existing = rescore or db.scalar(
        select(Alert).where(Alert.group_key == group, Alert.status != AlertStatus.CLOSED)
    )
    # A backfilled repeat must not reset a newer, already scored alert to pending.
    # The older window's closure only revisits alerts whose last_seen falls inside it.
    if existing and not rescore and aligned(finding.last_seen) < aligned(existing.last_seen):
        status = existing.ml_status
        p = db.scalar(
            select(MlWindow.p).where(
                MlWindow.device_id == device.id,
                MlWindow.window_start == aligned(existing.last_seen),
            )
        )
    kinds = _existing(db, existing.id) if existing else {}
    links = [] if rescore else related(db, finding, group)
    for link in links:
        if kinds.get(link.other) != RelationshipType.VERIFIED:
            kinds[link.other] = link.kind
    risk = _risk(finding, device, kinds, status, p)
    alert = services.raise_alert(db, finding, risk)
    if alert.status == AlertStatus.CLOSED:
        return
    db.flush()
    connect(db, alert, links)
    append_alert(db, alert, risk)
    append_device(db, device.id)
    incident = services.promote(db, alert)
    if incident:
        append_incident(db, incident)


def detect(
    db: Session,
    services: PlatformServices,
    device: DeviceContext,
    draft: FindingDraft,
    status: MlStatus = MlStatus.PENDING,
) -> None:
    finding = record_finding(db, draft)
    if (
        db.scalar(select(AlertFinding.alert_id).where(AlertFinding.finding_id == finding.id))
        is None
    ):
        publish(db, services, device, finding, status, draft.anomaly_score)
