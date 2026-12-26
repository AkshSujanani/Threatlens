"""Audit log writer. Phase 1 (platform) implements it."""

from typing import Any

from sqlalchemy.orm import Session

from app.contracts.pipeline import AuditActor, AuditTarget


def write_audit(
    db: Session,
    actor: AuditActor,
    action: str,
    target: AuditTarget,
    outcome: str,
    detail: dict[str, Any],
) -> None:
    raise NotImplementedError
