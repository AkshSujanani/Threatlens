"""Read side of incidents. The `user` role sees an incident when it owns a device in it, and then
only the alerts from its own devices."""

from collections.abc import Iterable
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, Row, Select, exists, func, select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.pagination import decode_int_cursor, split_page
from app.core.schemas import UserRef
from app.core.security import CurrentUser
from app.modules.alerts.models import Alert
from app.modules.alerts.queries import select_alerts, to_summaries
from app.modules.auth.models import User
from app.modules.devices.models import Device
from app.modules.devices.service import visible_to
from app.modules.incidents.models import Incident, IncidentTimelineEntry
from app.modules.incidents.schemas import (
    IncidentDetail,
    IncidentFilters,
    IncidentPage,
    IncidentSummary,
    TimelineEntryOut,
)

# incident, assignee email, visible alerts
type IncidentRow = Row[Incident, str, int]

_ACTOR_LABELS = {"cli": "Command line", "agent": "Agent"}


def incident_visible_to(user: CurrentUser) -> ColumnElement[bool]:
    return exists().where(
        Alert.incident_id == Incident.id, Device.id == Alert.device_id, visible_to(user)
    )


def _select_incidents(user: CurrentUser) -> Select[Incident, str, int]:
    alert_count = (
        select(func.count())
        .select_from(Alert)
        .join(Device, Device.id == Alert.device_id)
        .where(Alert.incident_id == Incident.id, visible_to(user))
        .correlate(Incident)
        .scalar_subquery()
    )
    return (
        select(Incident, User.email, alert_count)
        .outerjoin(User, User.id == Incident.assigned_to)
        .where(incident_visible_to(user))
    )


def _summary_fields(row: IncidentRow) -> dict[str, Any]:
    incident, email, alert_count = row
    columns = IncidentSummary.model_fields.keys() - {"assigned_to", "alert_count"}
    assignee = (
        UserRef(id=incident.assigned_to, email=email) if incident.assigned_to is not None else None
    )
    return {
        **{name: getattr(incident, name) for name in columns},
        "assigned_to": assignee,
        "alert_count": alert_count,
    }


def list_incidents(db: Session, user: CurrentUser, filters: IncidentFilters) -> IncidentPage:
    query = _select_incidents(user)
    if filters.state is not None:
        query = query.where(Incident.state == filters.state)
    if filters.risk_level is not None:
        query = query.where(Incident.risk_level == filters.risk_level)
    if filters.cursor is not None:
        query = query.where(Incident.number < decode_int_cursor(filters.cursor))
    rows = db.execute(query.order_by(Incident.number.desc()).limit(filters.limit + 1)).all()
    page, next_cursor = split_page(rows, filters.limit, lambda row: row[0].number)
    items = [IncidentSummary(**_summary_fields(row)) for row in page]
    return IncidentPage(items=items, next_cursor=next_cursor)


def get_incident(db: Session, user: CurrentUser, incident_id: UUID) -> IncidentDetail:
    row = db.execute(_select_incidents(user).where(Incident.id == incident_id)).one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "Incident not found")
    alerts = db.execute(
        select_alerts(user)
        .where(Alert.incident_id == incident_id)
        .order_by(Alert.risk_score.desc(), Alert.id)
    ).all()
    timeline = db.scalars(
        select(IncidentTimelineEntry)
        .where(IncidentTimelineEntry.incident_id == incident_id)
        .order_by(IncidentTimelineEntry.id)
    ).all()
    return IncidentDetail(
        **_summary_fields(row),
        closure_reason=row[0].closure_reason,
        alerts=to_summaries(alerts),
        timeline=to_timeline(db, timeline),
    )


def to_timeline(db: Session, entries: Iterable[IncidentTimelineEntry]) -> list[TimelineEntryOut]:
    entries = list(entries)
    user_ids = {UUID(e.actor_id) for e in entries if e.actor_type == "user" and e.actor_id}
    emails = {
        str(user_id): email
        for user_id, email in db.execute(select(User.id, User.email).where(User.id.in_(user_ids)))
    }
    columns = TimelineEntryOut.model_fields.keys() - {"actor_label"}
    return [
        TimelineEntryOut(
            actor_label=emails.get(entry.actor_id or "")
            or _ACTOR_LABELS.get(entry.actor_type, "System"),
            **{name: getattr(entry, name) for name in columns},
        )
        for entry in entries
    ]
