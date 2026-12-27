"""Alert lifecycle: grouping, suppression and analyst changes."""

from datetime import timedelta
from uuid import UUID

from sqlalchemy import distinct, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, RiskLevel, RiskSubject
from app.contracts.pipeline import AuditActor, AuditTarget, RiskResult, make_group_key
from app.core.audit import SUCCESS, write_audit
from app.core.errors import ApiError
from app.modules.alerts.models import Alert, AlertFinding
from app.modules.alerts.risk_history import record_risk_score, refresh_device_risk
from app.modules.alerts.schemas import AlertUpdate
from app.modules.detection.models import Finding, FindingEvent

SUPPRESS_AFTER_CLOSING = timedelta(minutes=60)

_BANDS = list(RiskLevel)  # LOW to CRITICAL


def raise_or_update_alert(db: Session, finding: Finding, risk: RiskResult) -> Alert:
    """Group the finding into the alert that is not closed for its key, or open one (R20, R21).

    Runs in the caller's transaction and never commits. Calling it again with the same finding
    links nothing twice, so it also serves to rescore an alert once its ML window has closed.
    """
    db.flush()  # the finding and its events may still be pending
    known = db.scalars(
        select(Alert)
        .join(AlertFinding, AlertFinding.alert_id == Alert.id)
        .where(AlertFinding.finding_id == finding.id)
        .with_for_update(of=Alert)
        .execution_options(populate_existing=True)
    ).first()
    if known is not None:
        return known if known.status is AlertStatus.CLOSED else _add_to_alert(db, known, None, risk)

    group_key = make_group_key(finding.rule_id, finding.device_id, finding.entity)
    while True:
        alert = _lock_open_alert(db, group_key)
        if alert is not None:
            return _add_to_alert(db, alert, finding, risk)
        closed = _lock_recently_closed_alert(db, group_key)
        if closed is not None and not _is_higher(risk.level, closed.risk_level):
            db.add(AlertFinding(alert_id=closed.id, finding_id=finding.id))
            closed.suppressed_count += 1
            db.flush()
            return closed
        alert = _open_alert(db, group_key, finding, risk)
        if alert is not None:
            return _add_to_alert(db, alert, finding, risk)
        # An analyst reopened the closed alert at this moment, so the next pass finds it.


def _is_higher(level: RiskLevel, than: RiskLevel) -> bool:
    return _BANDS.index(level) > _BANDS.index(than)


def _lock_open_alert(db: Session, group_key: str) -> Alert | None:
    return db.scalars(
        select(Alert)
        .where(Alert.group_key == group_key, Alert.status != AlertStatus.CLOSED)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()


def _lock_recently_closed_alert(db: Session, group_key: str) -> Alert | None:
    return db.scalars(
        select(Alert)
        .where(
            Alert.group_key == group_key,
            Alert.status == AlertStatus.CLOSED,
            Alert.closed_at > func.now() - SUPPRESS_AFTER_CLOSING,
        )
        .order_by(Alert.closed_at.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()


def _open_alert(db: Session, group_key: str, finding: Finding, risk: RiskResult) -> Alert | None:
    """Return None if another transaction opened an alert for this key first."""
    alert_id = db.scalar(
        insert(Alert)
        .values(
            device_id=finding.device_id,
            group_key=group_key,
            rule_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity,
            risk_score=risk.score,
            risk_level=risk.level,
            ml_status=risk.inputs.ml_status,
            first_seen=finding.first_seen,
            last_seen=finding.last_seen,
        )
        .on_conflict_do_nothing(
            index_elements=[Alert.group_key], index_where=text("status <> 'closed'")
        )
        .returning(Alert.id)
    )
    return db.get(Alert, alert_id) if alert_id is not None else None


def _add_to_alert(db: Session, alert: Alert, finding: Finding | None, risk: RiskResult) -> Alert:
    """Link the finding, if it is new, and make `risk` the alert's current risk."""
    if finding is not None:
        db.add(AlertFinding(alert_id=alert.id, finding_id=finding.id))
        db.flush()
        _recount(db, alert)
    alert.risk_score = risk.score
    alert.risk_level = risk.level
    alert.ml_status = risk.inputs.ml_status
    db.flush()
    record_risk_score(
        db,
        RiskSubject.ALERT,
        alert.id,
        risk.score,
        risk.level,
        risk.factors(),
        risk.risk_version,
    )
    refresh_device_risk(db, alert.device_id)
    return alert


def _recount(db: Session, alert: Alert) -> None:
    """Derive the count and time range from linked rows. A counter would drift on a retry."""
    alert.event_count = db.scalars(
        select(func.count(distinct(FindingEvent.event_id)))
        .join(AlertFinding, AlertFinding.finding_id == FindingEvent.finding_id)
        .where(AlertFinding.alert_id == alert.id)
    ).one()
    first_seen, last_seen = db.execute(
        select(func.min(Finding.first_seen), func.max(Finding.last_seen))
        .join(AlertFinding, AlertFinding.finding_id == Finding.id)
        .where(AlertFinding.alert_id == alert.id)
    ).one()
    if first_seen is not None:
        alert.first_seen, alert.last_seen = first_seen, last_seen


def update_alert(db: Session, actor: AuditActor, alert_id: UUID, body: AlertUpdate) -> None:
    """Acknowledge, close with a verdict, or reopen. Commits."""
    alert = db.get(Alert, alert_id, with_for_update=True)
    if alert is None:
        raise ApiError(404, "not_found", "Alert not found")
    before = alert.status
    now = db.scalars(select(func.now())).one()  # before any change, because a query flushes
    detail = {
        "from": before.value,
        "to": body.status.value,
        "verdict": body.verdict.value if body.verdict else None,
        "note_changed": body.note is not None and body.note != alert.note,
    }
    alert.status = body.status
    alert.verdict = body.verdict
    if body.note is not None:
        alert.note = body.note
    if body.status is not AlertStatus.CLOSED:
        alert.closed_at = None
    elif before is not AlertStatus.CLOSED:
        # Correcting the verdict later does not restart the suppression window.
        alert.closed_at = now
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ApiError(
            409, "group_already_open", "A newer alert for the same activity is already open"
        ) from None
    if before is AlertStatus.CLOSED and body.status is not AlertStatus.CLOSED:
        _recount(db, alert)  # hits that were suppressed while it was closed now count
    refresh_device_risk(db, alert.device_id)
    write_audit(
        db, actor, "alert.update", AuditTarget(type="alert", id=str(alert.id)), SUCCESS, detail
    )
    db.commit()
