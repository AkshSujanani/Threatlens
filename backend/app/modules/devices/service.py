"""Enrolment, heartbeats and device management."""

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, Row, Select, and_, case, func, literal, select, update
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, ConfirmedControl, DeviceStatus, RiskLevel, Role
from app.contracts.pipeline import AuditActor, AuditTarget
from app.core.audit import FAILURE, SUCCESS, write_audit, write_audit_separately
from app.core.errors import ApiError
from app.core.pagination import decode_uuid_cursor, split_page
from app.core.permissions import Permission, has_permission
from app.core.schemas import UserRef
from app.core.security import (
    CurrentAgent,
    CurrentUser,
    format_credential,
    hash_token,
    new_credential_secret,
    new_enrolment_token,
)
from app.modules.alerts.models import Alert
from app.modules.auth.models import User
from app.modules.devices.coverage import rule_coverage
from app.modules.devices.models import AgentCredential, Device, EnrolmentToken
from app.modules.devices.schemas import (
    AgentHealth,
    DeviceDetail,
    DeviceFilters,
    DevicePage,
    DeviceRuleStatus,
    DeviceSummary,
    DeviceUpdate,
    EnrolmentTokenCreate,
    EnrolmentTokenCreated,
    EnrolRequest,
    EnrolResponse,
    HeartbeatRequest,
)

ENROLMENT_TOKEN_LIFETIME = timedelta(minutes=15)
OFFLINE_AFTER = timedelta(seconds=180)

# device, owner email, online, risk score, risk level
type DeviceRow = Row[Device, str, bool, Any, Any]


def visible_to(user: CurrentUser) -> ColumnElement[bool]:
    """SQL filter on `devices`. The `user` role sees only the devices it owns (R36)."""
    if user.role is Role.USER:
        return Device.owner_user_id == user.id
    return literal(True)


def is_online() -> ColumnElement[bool]:
    return and_(
        Device.status == DeviceStatus.ACTIVE,
        func.coalesce(Device.last_seen_at > func.now() - OFFLINE_AFTER, False),
    )


# Agent side


def enrol(db: Session, actor: AuditActor, body: EnrolRequest) -> EnrolResponse:
    """Use up a one-time token. The single UPDATE lets only one of two parallel calls win."""
    now = func.now()
    token = db.execute(
        update(EnrolmentToken)
        .where(
            EnrolmentToken.token_hash == hash_token(body.token.get_secret_value()),
            EnrolmentToken.used_at.is_(None),
            EnrolmentToken.expires_at > now,
        )
        .values(used_at=now)
        .returning(EnrolmentToken.id, EnrolmentToken.kind)
    ).one_or_none()
    if token is None:
        db.rollback()
        target = AuditTarget(type="enrolment_token", id=None)
        write_audit_separately(actor, "device.enrol", target, FAILURE, {})
        raise ApiError(401, "enrolment_failed", "The enrolment token is not valid")

    device = Device(
        hostname=body.hostname,
        kind=token.kind,
        os_version=body.os_version,
        agent_version=body.agent_version,
        consent_version=body.consent_version,
        consented_at=now,
    )
    db.add(device)
    db.flush()
    secret = new_credential_secret()
    credential = AgentCredential(device_id=device.id, secret_hash=hash_token(secret))
    db.add(credential)
    db.execute(
        update(EnrolmentToken).where(EnrolmentToken.id == token.id).values(device_id=device.id)
    )
    db.flush()
    write_audit(
        db,
        actor.model_copy(update={"type": "agent", "id": str(credential.id)}),
        "device.enrol",
        AuditTarget(type="device", id=str(device.id)),
        SUCCESS,
        {
            "kind": token.kind.value,
            "enrolment_token_id": str(token.id),
            "consent_version": body.consent_version,
        },
    )
    db.commit()
    return EnrolResponse(
        device_id=device.id, kind=token.kind, credential=format_credential(credential.id, secret)
    )


def record_heartbeat(db: Session, agent: CurrentAgent, body: HeartbeatRequest) -> None:
    health = body.model_dump(mode="json", include=set(AgentHealth.model_fields))
    db.execute(
        update(Device)
        .where(Device.id == agent.device_id)
        .values(
            last_seen_at=func.now(),
            agent_version=body.agent_version,
            utc_offset_minutes=body.utc_offset_minutes,
            agent_health=health,
        )
    )
    db.commit()


# Dashboard side


def create_enrolment_token(
    db: Session, actor: AuditActor, user: CurrentUser, body: EnrolmentTokenCreate
) -> EnrolmentTokenCreated:
    plaintext = new_enrolment_token()
    expires_at: datetime = db.scalars(select(func.now() + ENROLMENT_TOKEN_LIFETIME)).one()
    token = EnrolmentToken(
        token_hash=hash_token(plaintext),
        kind=body.kind,
        created_by=user.id,
        expires_at=expires_at,
    )
    db.add(token)
    db.flush()
    target = AuditTarget(type="enrolment_token", id=str(token.id))
    write_audit(
        db, actor, "device.create_enrolment_token", target, SUCCESS, {"kind": body.kind.value}
    )
    db.commit()
    return EnrolmentTokenCreated(
        id=token.id, kind=token.kind, token=plaintext, expires_at=expires_at
    )


def _select_devices(user: CurrentUser) -> Select[Device, str, bool, Any, Any]:
    # Device risk is the highest alert that is not closed, else 0 (R32).
    top_alert = (
        select(Alert.risk_score, Alert.risk_level)
        .where(Alert.device_id == Device.id, Alert.status != AlertStatus.CLOSED)
        .order_by(Alert.risk_score.desc())
        .limit(1)
        .lateral("top_alert")
    )
    has_alert = top_alert.c.risk_score.is_not(None)
    return (
        select(
            Device,
            User.email,
            is_online(),
            case((has_alert, top_alert.c.risk_score), else_=0.0),
            case((has_alert, top_alert.c.risk_level), else_=RiskLevel.LOW),
        )
        .outerjoin(User, User.id == Device.owner_user_id)
        .outerjoin(top_alert, literal(True))
        .where(visible_to(user))
    )


def _summary_fields(row: DeviceRow) -> dict[str, Any]:
    device, owner_email, online, risk_score, risk_level = row
    owner = (
        UserRef(id=device.owner_user_id, email=owner_email)
        if device.owner_user_id is not None
        else None
    )
    columns = DeviceSummary.model_fields.keys() - {"online", "owner", "risk_score", "risk_level"}
    return {
        **{name: getattr(device, name) for name in columns},
        "online": online,
        "owner": owner,
        "risk_score": risk_score,
        "risk_level": risk_level,
    }


def list_devices(db: Session, user: CurrentUser, filters: DeviceFilters) -> DevicePage:
    query = _select_devices(user)
    if filters.status is not None:
        query = query.where(Device.status == filters.status)
    if filters.kind is not None:
        query = query.where(Device.kind == filters.kind)
    if filters.cursor is not None:
        query = query.where(Device.id < decode_uuid_cursor(filters.cursor))
    rows: Sequence[DeviceRow] = db.execute(
        query.order_by(Device.id.desc()).limit(filters.limit + 1)
    ).all()
    page, next_cursor = split_page(rows, filters.limit, lambda row: row[0].id)
    items = [DeviceSummary(**_summary_fields(row)) for row in page]
    return DevicePage(items=items, next_cursor=next_cursor)


def get_device(db: Session, user: CurrentUser, device_id: UUID) -> DeviceDetail:
    row = db.execute(_select_devices(user).where(Device.id == device_id)).one_or_none()
    if row is None:
        raise _not_found()
    device = row[0]
    health = device.agent_health
    return DeviceDetail(
        **_summary_fields(row),
        confirmed_controls=[ConfirmedControl(value) for value in device.confirmed_controls],
        utc_offset_minutes=device.utc_offset_minutes,
        agent_health=AgentHealth.model_validate(health) if health is not None else None,
        rules=[
            DeviceRuleStatus(rule_id=c.rule.rule_id, state=c.state, reason=c.reason)
            for c in rule_coverage(health)
        ],
        consent_version=device.consent_version,
        consented_at=device.consented_at,
    )


def update_device(
    db: Session, actor: AuditActor, user: CurrentUser, device_id: UUID, body: DeviceUpdate
) -> DeviceDetail:
    changes = body.model_dump(mode="json", include=body.model_fields_set)
    if "owner_user_id" in changes and not has_permission(user, Permission.DEVICE_ASSIGN_OWNER):
        raise ApiError(403, "forbidden", "Only an administrator may change the owner")
    device = _lock_device(db, user, device_id)
    if body.owner_user_id is not None and db.get(User, body.owner_user_id) is None:
        raise ApiError(422, "unknown_owner", "The new owner does not exist")

    changed: dict[str, dict[str, Any]] = {}
    for name in sorted(changes):
        old, new = getattr(device, name), getattr(body, name)
        if name == "confirmed_controls":
            old, new = sorted(old), sorted(control.value for control in new)
        if old != new:
            changed[name] = {"from": _json_value(old), "to": _json_value(new)}
            setattr(device, name, new)
    if changed:
        target = AuditTarget(type="device", id=str(device.id))
        write_audit(db, actor, "device.update", target, SUCCESS, changed)
    db.commit()
    return get_device(db, user, device_id)


def _json_value(value: Any) -> Any:
    return str(value) if isinstance(value, UUID) else value


def revoke_device(
    db: Session, actor: AuditActor, user: CurrentUser, device_id: UUID
) -> DeviceDetail:
    """The agent gets 401 on its next request. Revoking twice changes nothing."""
    device = _lock_device(db, user, device_id)
    if device.status is not DeviceStatus.REVOKED:
        device.status = DeviceStatus.REVOKED
        db.execute(
            update(AgentCredential)
            .where(AgentCredential.device_id == device.id, AgentCredential.revoked_at.is_(None))
            .values(revoked_at=func.now())
        )
        target = AuditTarget(type="device", id=str(device.id))
        write_audit(db, actor, "device.revoke", target, SUCCESS, {})
    db.commit()
    return get_device(db, user, device_id)


def _lock_device(db: Session, user: CurrentUser, device_id: UUID) -> Device:
    device = db.scalars(
        select(Device).where(Device.id == device_id, visible_to(user)).with_for_update()
    ).one_or_none()
    if device is None:
        raise _not_found()
    return device


def _not_found() -> ApiError:
    return ApiError(404, "not_found", "Device not found")
