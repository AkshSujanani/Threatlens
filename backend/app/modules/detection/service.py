"""Deterministic event-time detection and idempotent finding storage."""

from datetime import timedelta
from hashlib import sha256
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.contracts.enums import FindingSource
from app.contracts.pipeline import (
    NO_ENTITY,
    CorrelationHit,
    CorrelationState,
    EnrichedEvent,
    FindingDraft,
)
from app.models import Alert, Finding, FindingEvent
from app.modules.detection.rules import ALLOWLIST, RULES, Rule, field, matches

LATENESS = timedelta(minutes=10)
HISTORY = timedelta(minutes=30)
SKEW = timedelta(minutes=5)


def _entity(rule: Rule, data: dict[str, Any]) -> str:
    result = "|".join(str(field(data, path) or NO_ENTITY).casefold() for path in rule.entity)
    # B-tree keys must fit a PostgreSQL index tuple even for long multibyte paths.
    if len(result.encode()) > 2000:
        return "sha256:" + sha256(result.encode()).hexdigest()
    return result or NO_ENTITY


def _draft(rule: Rule, row: EnrichedEvent, entity: str, hits: list[CorrelationHit]) -> FindingDraft:
    trigger = hits[-1]
    return FindingDraft(
        source=FindingSource.RULE,
        rule_id=rule.id,
        model_version_id=None,
        device_id=row.device.id,
        entity=entity,
        trigger_event_id=str(trigger.event_id),
        severity=rule.level,
        confidence=rule.confidence,
        anomaly_score=None,
        title=rule.title,
        evidence={
            "entity": entity,
            "trigger_pk": trigger.event_pk,
            "predecessor_pk": hits[-2].event_pk
            if rule.correlation and rule.correlation.follows
            else None,
            "count": len(hits),
            "minutes": rule.correlation.minutes if rule.correlation else None,
        },
        attack_techniques=tuple(rule.attack),
        first_seen=hits[0].occurred_at,
        last_seen=trigger.occurred_at,
        event_pks=tuple(h.event_pk for h in hits),
    )


def _append(hits: list[CorrelationHit], hit: CorrelationHit) -> None:
    hits.append(hit)
    if len(hits) > 1 and hits[-2].occurred_at > hit.occurred_at:
        hits.sort(key=lambda h: (h.occurred_at, h.event_pk))


def _correlate(
    rule: Rule, row: EnrichedEvent, entity: str, hit: CorrelationHit, state: CorrelationState
) -> list[FindingDraft]:
    """A late hit can complete a count at an already seen, later trigger."""
    spec = rule.correlation
    if not spec or entity == NO_ENTITY or (spec.distinct and not hit.value):
        return []
    key = f"{row.device.id}:{entity}"
    hits = state.hits.setdefault((rule.id, key), [])
    _append(hits, hit)
    span = timedelta(minutes=spec.minutes)
    drafts = []
    if spec.follows:
        prior = state.hits.get((spec.follows + ":trigger", key), [])
        eligible = [h for h in prior if hit.occurred_at - span <= h.occurred_at < hit.occurred_at]
        if eligible:
            drafts.append(_draft(rule, row, entity, [eligible[-1], hit]))
        return drafts

    fired = state.hits.setdefault((rule.id + ":trigger", key), [])
    known = {h.event_pk for h in fired}
    for i in range(len(hits) - 1, -1, -1):
        trigger = hits[i]
        if trigger.occurred_at < hit.occurred_at or (
            trigger is not hit
            and trigger.event_pk < hit.event_pk
            and trigger.occurred_at == hit.occurred_at
        ):
            break
        if trigger.event_pk in known or trigger.occurred_at - hit.occurred_at > span:
            continue
        window = [h for h in hits[: i + 1] if trigger.occurred_at - h.occurred_at <= span]
        count = len({h.value for h in window}) if spec.distinct else len(window)
        if count < spec.threshold:
            continue
        _append(fired, trigger)
        if spec.generate:
            drafts.append(_draft(rule, row, entity, window))
        for seq in RULES.values():
            if not seq.correlation or seq.correlation.follows != rule.id:
                continue
            for success in state.hits.get((seq.id, key), []):
                if (
                    trigger.occurred_at
                    < success.occurred_at
                    <= trigger.occurred_at + timedelta(minutes=seq.correlation.minutes)
                ):
                    drafts.append(_draft(seq, row, entity, [trigger, success]))
    return drafts


def _paired(row: EnrichedEvent, state: CorrelationState) -> bool:
    svc = row.event.service
    if not svc or not svc.name or not svc.path:
        return False
    name, path = svc.name.casefold(), svc.path.casefold()
    key = (row.device.id, name, path)
    group = f"{row.device.id}:{name}|{path}"
    last = state.service_installs.get(key)
    recent = state.hits.get(("install", group), [])
    if (
        last
        and abs(row.event.occurred_at - last) <= timedelta(seconds=60)
        and recent
        and recent[-1].value != row.event.source.code
    ):
        return True
    state.service_installs[key] = row.event.occurred_at
    state.hits["install", group] = [
        CorrelationHit(row.event.occurred_at, row.id, row.event.event_id, row.event.source.code)
    ]
    return False


def evaluate_rules(events: list[EnrichedEvent], state: CorrelationState) -> list[FindingDraft]:
    drafts: dict[str, FindingDraft] = {}
    for row in sorted(events, key=lambda e: (e.event.occurred_at, e.id)):
        event, device = row.event, row.device.id
        capped = min(event.occurred_at, row.received_at + SKEW)
        mark = max(state.watermarks.get(device, capped), capped)
        state.watermarks[device] = mark
        data = event.model_dump(mode="json", exclude={"synthetic"}, exclude_none=True)
        data["device"] = row.device.model_dump(mode="json", exclude={"kind"})
        for rule in RULES.values():
            if not rule.matches(data) or any(
                e.rule_id == rule.id
                and row.received_at.date() < e.expiry
                and matches(data, e.conditions)
                for e in ALLOWLIST
            ):
                continue
            if rule.id == "TL-SVC-001" and _paired(row, state):
                continue
            entity = _entity(rule, data)
            spec = rule.correlation
            value = field(data, spec.distinct) if spec and spec.distinct else None
            hit = CorrelationHit(
                event.occurred_at, row.id, event.event_id, str(value).casefold() if value else None
            )
            if not spec:
                found = [_draft(rule, row, entity, [hit])]
            elif event.occurred_at < mark - LATENESS or event.occurred_at > row.received_at + SKEW:
                continue
            else:
                found = _correlate(rule, row, entity, hit, state)
            for draft in found:
                drafts[draft.dedup_key] = draft

    for device in {e.device.id for e in events}:
        cutoff = state.watermarks[device] - HISTORY
        for key in list(state.hits):
            if key[1].startswith(f"{device}:"):
                state.hits[key] = [h for h in state.hits[key] if h.occurred_at >= cutoff]
                if not state.hits[key]:
                    del state.hits[key]
        for svc, at in list(state.service_installs.items()):
            if svc[0] == device and at < cutoff:
                del state.service_installs[svc]
    return list(drafts.values())


def record_finding(db: Session, draft: FindingDraft) -> Finding:
    values = draft.model_dump(exclude={"event_pks", "trigger_event_id"})
    stmt = (
        insert(Finding)
        .values(**values, dedup_key=draft.dedup_key, event_count=len(set(draft.event_pks)))
        .on_conflict_do_nothing(index_elements=["dedup_key"])
        .returning(Finding)
    )
    finding = db.scalar(stmt)
    if finding is None:
        return db.scalars(select(Finding).where(Finding.dedup_key == draft.dedup_key)).one()
    if draft.event_pks:
        db.execute(
            insert(FindingEvent),
            [{"finding_id": finding.id, "event_id": pk} for pk in set(draft.event_pks)],
        )
    return finding


def explain(alert: Alert) -> str:
    """Safe for summaries without event:read. Never interpolate raw user or command text."""
    rule = RULES.get(alert.rule_id or "")
    reason = rule.title if rule else "Unusual activity in repeated 15-minute windows"
    if rule and rule.correlation:
        reason += f" within {rule.correlation.minutes} minutes"
    noun = "event" if alert.event_count == 1 else "events"
    return (
        f"{reason}. {alert.event_count} linked {noun}. "
        f"Risk {alert.risk_score:.1f} ({alert.risk_level})."
    )
