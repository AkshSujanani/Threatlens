"""Incident lifecycle: promotion from alerts, the state machine and notes.

Lock order is always alerts first, then the incident.
"""

from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID

from sqlalchemy import ColumnElement, and_, exists, func, or_, select, update
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from app.contracts.enums import (
    AlertStatus,
    IncidentState,
    RelationshipType,
    RiskLevel,
    RiskSubject,
)
from app.contracts.pipeline import AuditActor, AuditTarget
from app.core.audit import SUCCESS, SYSTEM_ACTOR, write_audit
from app.core.errors import ApiError
from app.core.security import CurrentUser
from app.modules.alerts.models import Alert, AlertFinding, AlertRelationship
from app.modules.alerts.risk_history import record_risk_score
from app.modules.detection.models import Finding
from app.modules.devices.models import Device
from app.modules.incidents.models import Incident, IncidentTimelineEntry
from app.modules.incidents.schemas import IncidentCreate, IncidentUpdate

PROMOTE_AT_SCORE = 50.0
RELATED_WITHIN = timedelta(minutes=60)
ATTACH_WITHIN = timedelta(hours=24)

_S = IncidentState
TRANSITIONS: dict[IncidentState, frozenset[IncidentState]] = {
    _S.NEW: frozenset({_S.INVESTIGATING, _S.FALSE_POSITIVE}),
    _S.INVESTIGATING: frozenset({_S.CONTAINED, _S.RESOLVED, _S.FALSE_POSITIVE}),
    _S.CONTAINED: frozenset({_S.INVESTIGATING, _S.RESOLVED}),
    _S.RESOLVED: frozenset({_S.INVESTIGATING}),
    _S.FALSE_POSITIVE: frozenset({_S.INVESTIGATING}),
}
CLOSED_STATES = frozenset({_S.RESOLVED, _S.FALSE_POSITIVE})


# Promotion, called by the worker


def promote_if_needed(db: Session, alert: Alert) -> Incident | None:
    """Open or join an incident, or refresh the one the alert is already in.

    Runs in the caller's transaction and never commits. A closed incident is never reopened or
    changed here: only an analyst may do that.
    """
    db.flush()
    db.refresh(alert, with_for_update=True)
    if alert.status is AlertStatus.CLOSED:
        return None  # a suppressed hit
    if alert.incident_id is not None:
        incident = db.get(Incident, alert.incident_id, with_for_update=True, populate_existing=True)
        if incident is None or incident.state in CLOSED_STATES:
            return None
        _attach(db, SYSTEM_ACTOR, incident, _lock_unassigned_related(db, alert))
        return incident

    related = _verified_related_alerts(db, alert)
    if not _qualifies(alert, related):
        return None
    members = [alert, *_lock_unassigned_related(db, alert)]
    incident = _find_active_incident(db, alert)
    if incident is None:
        incident = _open_incident(db, SYSTEM_ACTOR, members, None)
    _attach(db, SYSTEM_ACTOR, incident, members)
    return incident


def _qualifies(alert: Alert, related: Sequence[Alert]) -> bool:
    if alert.risk_score >= PROMOTE_AT_SCORE:
        return True
    # Two alerts from different rules, linked by a hard identifier, at least one MEDIUM or above
    return any(
        other.rule_id != alert.rule_id
        and (alert.risk_level is not RiskLevel.LOW or other.risk_level is not RiskLevel.LOW)
        for other in related
    )


def _verified_link(alert_id: UUID, other_id: InstrumentedAttribute[UUID]) -> ColumnElement[bool]:
    link = aliased(AlertRelationship)
    return exists().where(
        link.type == RelationshipType.VERIFIED,
        or_(
            and_(link.from_alert_id == alert_id, link.to_alert_id == other_id),
            and_(link.to_alert_id == alert_id, link.from_alert_id == other_id),
        ),
    )


def _related_conditions(alert: Alert) -> tuple[ColumnElement[bool], ...]:
    """Verified, on the same device, not closed, and at most 60 minutes apart in event time."""
    return (
        Alert.id != alert.id,
        Alert.device_id == alert.device_id,
        Alert.status != AlertStatus.CLOSED,
        Alert.first_seen <= alert.last_seen + RELATED_WITHIN,
        Alert.last_seen >= alert.first_seen - RELATED_WITHIN,
        _verified_link(alert.id, Alert.id),
    )


def _verified_related_alerts(db: Session, alert: Alert) -> Sequence[Alert]:
    return db.scalars(select(Alert).where(*_related_conditions(alert))).all()


def _lock_unassigned_related(db: Session, alert: Alert) -> Sequence[Alert]:
    """Related alerts join the same incident, whichever of them was scored first."""
    return db.scalars(
        select(Alert)
        .where(*_related_conditions(alert), Alert.incident_id.is_(None))
        .order_by(Alert.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()


def _find_active_incident(db: Session, alert: Alert) -> Incident | None:
    """The most recently active open incident on the same device, or with a hard ID in common."""
    member = aliased(Alert)
    # Domain and local account SIDs name one principal everywhere. Other hard identifiers, such
    # as a logon ID, are unique on one device only, and well-known SIDs are shared by all.
    account_sids = select(Finding.entity).join(AlertFinding, AlertFinding.finding_id == Finding.id)
    own_sids = account_sids.where(
        AlertFinding.alert_id == alert.id, Finding.entity.startswith("S-1-5-21-")
    )
    shares_sid = exists().where(
        AlertFinding.alert_id == member.id,
        AlertFinding.finding_id == Finding.id,
        Finding.entity.in_(own_sids.scalar_subquery()),
    )
    return db.scalars(
        select(Incident)
        .where(
            Incident.state.not_in(CLOSED_STATES),
            Incident.last_activity_at > func.now() - ATTACH_WITHIN,
            exists().where(
                member.incident_id == Incident.id,
                or_(
                    member.device_id == alert.device_id,
                    _verified_link(alert.id, member.id),
                    shares_sid,
                ),
            ),
        )
        .order_by(Incident.last_activity_at.desc(), Incident.number.desc())
        .limit(1)
        .with_for_update(of=Incident)
        .execution_options(populate_existing=True)
    ).one_or_none()


def _open_incident(
    db: Session, actor: AuditActor, members: Sequence[Alert], title: str | None
) -> Incident:
    top = max(members, key=lambda alert: alert.risk_score)
    if title is None:
        hostname = db.scalars(select(Device.hostname).where(Device.id == top.device_id)).one()
        title = f"{top.title} on {hostname}"
    incident = Incident(title=title, risk_score=top.risk_score, risk_level=top.risk_level)
    db.add(incident)
    db.flush()
    _add_timeline(db, actor, incident, "created", to_state=IncidentState.NEW)
    detail = {"alert_ids": [str(alert.id) for alert in members]}
    write_audit(db, actor, "incident.create", _target(incident), SUCCESS, detail)
    return incident


def _attach(db: Session, actor: AuditActor, incident: Incident, alerts: Sequence[Alert]) -> None:
    """Add the alerts, then bring the incident's risk and activity time up to date."""
    for alert in alerts:
        alert.incident_id = incident.id
        # No hostname: the reader may own only some of the devices in this incident.
        _add_timeline(db, actor, incident, "alert_added", note=alert.title)
    db.flush()
    top = db.execute(
        select(Alert.id, Alert.risk_score, Alert.risk_level)
        .where(Alert.incident_id == incident.id)
        .order_by(Alert.risk_score.desc(), Alert.id)
        .limit(1)
    ).one()
    # `version` stays: it guards analyst edits, which this does not conflict with.
    incident.risk_score = top.risk_score
    incident.risk_level = top.risk_level
    incident.last_activity_at = db.scalars(select(func.now())).one()
    db.flush()
    record_risk_score(
        db,
        RiskSubject.INCIDENT,
        incident.id,
        top.risk_score,
        top.risk_level,
        {"top_alert_id": str(top.id)},
    )


# Analyst actions. Each one commits.


def create_incident(db: Session, actor: AuditActor, body: IncidentCreate) -> UUID:
    ids = set(body.alert_ids)
    alerts = db.scalars(
        select(Alert).where(Alert.id.in_(ids)).order_by(Alert.id).with_for_update()
    ).all()
    if len(alerts) != len(ids):
        raise ApiError(404, "not_found", "At least one alert does not exist")
    if any(alert.incident_id is not None for alert in alerts):
        raise ApiError(409, "already_in_incident", "At least one alert is already in an incident")
    incident = _open_incident(db, actor, alerts, body.title)
    _attach(db, actor, incident, alerts)
    db.commit()
    return incident.id


def update_incident(
    db: Session, actor: AuditActor, user: CurrentUser, incident_id: UUID, body: IncidentUpdate
) -> None:
    incident = _lock_incident(db, incident_id)
    if body.version != incident.version:
        raise ApiError(
            409, "version_conflict", "Someone else changed this incident. Reload it and try again"
        )
    before = incident.state
    now = db.scalars(select(func.now())).one()
    if body.state is not None:
        if body.state not in TRANSITIONS[before]:
            raise ApiError(
                409,
                "illegal_transition",
                f"An incident cannot move from {before.value} to {body.state.value}",
            )
        if before in CLOSED_STATES and body.note is None:
            raise ApiError(422, "reason_required", "Give a reason for reopening the incident")
        incident.state = body.state
        closing = body.state in CLOSED_STATES
        incident.closed_at = now if closing else None
        incident.closure_reason = body.note if closing else None
        if before in CLOSED_STATES:
            incident.last_activity_at = now  # new alerts may join it again
        _add_timeline(
            db, actor, incident, "state_changed", from_state=before, to_state=body.state,
            note=body.note,
        )  # fmt: skip
    if body.assign_to_me:
        incident.assigned_to = user.id
        # With a state change, the note is already on that entry.
        note = body.note if body.state is None else None
        _add_timeline(db, actor, incident, "assigned", note=note)
    incident.version += 1
    detail = {
        "from": before.value,
        "to": incident.state.value,
        "assigned_to_actor": body.assign_to_me,
        "version": incident.version,
    }
    write_audit(db, actor, "incident.update", _target(incident), SUCCESS, detail)
    db.commit()


def add_note(db: Session, actor: AuditActor, incident_id: UUID, note: str) -> IncidentTimelineEntry:
    """Notes only add, so they need no version and never conflict."""
    incident = _lock_incident(db, incident_id)
    entry = _add_timeline(db, actor, incident, "note_added", note=note)
    db.execute(update(Incident).where(Incident.id == incident.id).values(updated_at=func.now()))
    detail = {"timeline_entry_id": entry.id}
    write_audit(db, actor, "incident.add_note", _target(incident), SUCCESS, detail)
    db.commit()
    return entry


def _lock_incident(db: Session, incident_id: UUID) -> Incident:
    incident = db.get(Incident, incident_id, with_for_update=True)
    if incident is None:
        raise ApiError(404, "not_found", "Incident not found")
    return incident


def _add_timeline(
    db: Session,
    actor: AuditActor,
    incident: Incident,
    kind: str,
    *,
    from_state: IncidentState | None = None,
    to_state: IncidentState | None = None,
    note: str | None = None,
) -> IncidentTimelineEntry:
    entry = IncidentTimelineEntry(
        incident_id=incident.id,
        actor_type=actor.type,
        actor_id=actor.id,
        kind=kind,
        from_state=from_state,
        to_state=to_state,
        note=note,
    )
    db.add(entry)
    db.flush()
    return entry


def _target(incident: Incident) -> AuditTarget:
    return AuditTarget(type="incident", id=str(incident.id))
