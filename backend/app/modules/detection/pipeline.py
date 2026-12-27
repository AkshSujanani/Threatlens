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
from app.models import Alert, AlertFinding, AlertRelationship, Device, Finding, MlWindow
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
    touched = connect(db, alert, links)
    append_alert(db, alert, risk)
    append_device(db, device.id)
    incident = services.promote(db, alert)
    if incident:
        append_incident(db, incident)
    if not rescore:
        for peer_id in touched:
            _rescore_peer(db, services, peer_id)


def _rescore_peer(db: Session, services: PlatformServices, peer_id: UUID) -> None:
    """Recompute a peer alert's risk after a new relationship edge connects to it."""
    peer = db.get(Alert, peer_id, with_for_update=True)
    if peer is None or peer.status == AlertStatus.CLOSED:
        return
    latest = db.scalar(
        select(Finding)
        .join(AlertFinding, AlertFinding.finding_id == Finding.id)
        .where(AlertFinding.alert_id == peer.id)
        .order_by(Finding.last_seen.desc(), Finding.id.desc())
        .limit(1)
    )
    peer_device = db.get(Device, peer.device_id)
    if latest is None or peer_device is None:
        return
    ctx = DeviceContext(
        id=peer_device.id,
        hostname=peer_device.hostname,
        platform=peer_device.platform,
        kind=peer_device.kind,
        criticality=peer_device.criticality,
        exposure=peer_device.exposure,
        utc_offset_minutes=peer_device.utc_offset_minutes,
        confirmed_controls=peer_device.confirmed_controls,
    )
    p = db.scalar(
        select(MlWindow.p).where(
            MlWindow.device_id == peer.device_id,
            MlWindow.window_start == aligned(peer.last_seen),
        )
    )
    publish(db, services, ctx, latest, peer.ml_status, p, rescore=peer)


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
