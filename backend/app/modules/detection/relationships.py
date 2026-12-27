"""Only a hard identifier on the same host or an explicit sequence verifies a link."""

from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import BigInteger, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.contracts.enums import AlertStatus, RelationshipType
from app.models import Alert, AlertFinding, AlertRelationship, Finding, StoredEvent
from app.modules.detection.rules import field

VERIFIED = RelationshipType.VERIFIED
INFERRED = RelationshipType.INFERRED


@dataclass(frozen=True)
class Link:
    other: UUID
    kind: RelationshipType
    basis: str
    evidence: tuple[int, int]


def shared(a: dict[str, Any], b: dict[str, Any], *paths: str) -> bool:
    def values(data: dict[str, Any]) -> set[str]:
        return {
            str(field(data, p)).casefold()
            for p in paths
            if field(data, p) and field(data, p) not in ("-", "S-1-0-0", "0x0", "0.0.0.0", "::")  # noqa: S104
        }

    return bool(values(a) & values(b))


def classify(a: StoredEvent, b: StoredEvent, sequence: bool) -> tuple[RelationshipType, str] | None:
    data, prior = a.payload, b.payload
    delta = abs(a.occurred_at - b.occurred_at)
    if a.device_id == b.device_id:
        if sequence:
            return VERIFIED, "sequence"
        if shared(data, prior, "actor.logon_id", "target_user.logon_id"):
            return VERIFIED, "logon_id"
        if shared(data, prior, "actor.sid", "target_user.sid"):
            return VERIFIED, "user_sid"
        if shared(data, prior, "process.pid") and shared(data, prior, "process.started_at"):
            return VERIFIED, "process_pid_started_at"
        if shared(data, prior, "service.name") and shared(data, prior, "service.path"):
            return VERIFIED, "service_name_path"
        if delta <= timedelta(minutes=30):
            return INFERRED, "same_device_30m"
    elif delta <= timedelta(hours=1):
        if shared(data, prior, "src.ip"):
            return INFERRED, "source_ip"
        if shared(data, prior, "actor.name", "target_user.name"):
            return INFERRED, "username"
    return None


def related(db: Session, finding: Finding, group_key: str) -> list[Link]:
    if not finding.rule_id:
        return []
    event = db.get(StoredEvent, finding.evidence["trigger_pk"])
    if not event:
        return []
    hour = timedelta(hours=1)
    candidates = (
        select(Alert, StoredEvent)
        .join(AlertFinding, AlertFinding.alert_id == Alert.id)
        .join(Finding, Finding.id == AlertFinding.finding_id)
        .join(StoredEvent, StoredEvent.id == Finding.evidence["trigger_pk"].astext.cast(BigInteger))
        .where(
            Alert.group_key != group_key,
            Alert.status != AlertStatus.CLOSED,
            Alert.rule_id.is_not(None),
            Finding.last_seen.between(finding.last_seen - hour, finding.last_seen + hour),
        )
        .order_by(Finding.last_seen.desc(), Finding.id.desc())
    )
    links: dict[UUID, Link] = {}
    for other, prior in db.execute(candidates):
        if other.id in links and links[other.id].kind == VERIFIED:
            continue
        sequence = (
            finding.rule_id == "TL-AUTH-003"
            and other.rule_id == "TL-AUTH-001"
            and prior.id == finding.evidence.get("predecessor_pk")
        )
        result = classify(event, prior, sequence)
        if result:
            kind, basis = result
            links[other.id] = Link(other.id, kind, basis, (event.id, prior.id))
    return list(links.values())


def connect(db: Session, alert: Alert, links: list[Link]) -> list[UUID]:
    touched: list[UUID] = []
    for link in links:
        left, right = sorted((alert.id, link.other))
        inserted = db.scalar(
            insert(AlertRelationship)
            .values(
                from_alert_id=left,
                to_alert_id=right,
                type=link.kind,
                basis=link.basis,
                evidence_event_ids=list(link.evidence),
                created_by_rule=alert.rule_id,
            )
            .on_conflict_do_nothing()
            .returning(AlertRelationship.from_alert_id)
        )
        if inserted is not None:
            touched.append(link.other)
    return touched
