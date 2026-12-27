"""Audit log writer. Rows are append-only: see the grants and trigger in migration 0001."""

from typing import Any, Literal

from fastapi import Request
from sqlalchemy.orm import Session

from app.contracts.pipeline import AuditActor, AuditTarget
from app.core.db import get_sessionmaker
from app.core.errors import get_request_id
from app.core.models import AuditLog
from app.core.rate_limit import client_ip

SUCCESS = "success"
FAILURE = "failure"
DENIED = "denied"

SYSTEM_ACTOR = AuditActor(type="system", id=None, ip=None, request_id=None)
CLI_ACTOR = AuditActor(type="cli", id=None, ip=None, request_id=None)


def request_actor(
    request: Request, actor_type: Literal["user", "agent", "anonymous"], actor_id: object = None
) -> AuditActor:
    return AuditActor(
        type=actor_type,
        id=None if actor_id is None else str(actor_id),
        ip=client_ip(request),
        request_id=get_request_id(request),
    )


def write_audit(
    db: Session,
    actor: AuditActor,
    action: str,
    target: AuditTarget,
    outcome: str,
    detail: dict[str, Any],
) -> None:
    """Add a row in the caller's transaction. Never put a password, token or email in `detail`."""
    db.add(
        AuditLog(
            actor_type=actor.type,
            actor_id=actor.id,
            action=action,
            target_type=target.type,
            target_id=target.id,
            outcome=outcome,
            ip=actor.ip,
            request_id=actor.request_id,
            detail=detail,
        )
    )
    db.flush()


def write_audit_separately(
    actor: AuditActor, action: str, target: AuditTarget, outcome: str, detail: dict[str, Any]
) -> None:
    """Record a refused request in its own transaction, because the request's one rolls back."""
    with get_sessionmaker().begin() as db:
        write_audit(db, actor, action, target, outcome, detail)
