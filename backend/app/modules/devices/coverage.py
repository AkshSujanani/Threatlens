"""Which rules a device can feed, judged from the collector health in its latest heartbeat.

A rule that receives no events must not look like a healthy one, so it is shown as `blind`.

Collector names come from the agent. Any name that contains `security`, `system` or `defender`
counts as that Windows channel, and `replay` or `eventlog` counts as all three.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.contracts.enums import CollectorHealth, RuleState, Severity


class Channel(StrEnum):
    SECURITY = "Security"
    SYSTEM = "System"
    DEFENDER = "Defender"


@dataclass(frozen=True, slots=True)
class RuleInfo:
    """Title and severity repeat the rule's YAML file. A Phase 2 test should compare the two."""

    rule_id: str
    title: str
    severity: Severity
    channels: tuple[Channel, ...]  # any one of these is enough
    needs_audit_policy: bool = False  # Security events that a stock Windows client does not log


RULES: tuple[RuleInfo, ...] = (
    RuleInfo("TL-AUTH-001", "Repeated failed logons", Severity.MEDIUM, (Channel.SECURITY,)),
    RuleInfo("TL-AUTH-002", "Password spraying", Severity.HIGH, (Channel.SECURITY,)),
    RuleInfo(
        "TL-AUTH-003",
        "Successful logon after repeated failures",
        Severity.HIGH,
        (Channel.SECURITY,),
    ),
    RuleInfo("TL-ACCT-001", "Local account created", Severity.MEDIUM, (Channel.SECURITY,)),
    RuleInfo(
        "TL-ACCT-002",
        "Member added to local Administrators",
        Severity.HIGH,
        (Channel.SECURITY,),
        True,
    ),
    RuleInfo(
        "TL-SVC-001",
        "Suspicious service installation",
        Severity.HIGH,
        (Channel.SYSTEM, Channel.SECURITY),
    ),
    RuleInfo(
        "TL-TASK-001",
        "Suspicious scheduled task",
        Severity.MEDIUM,
        (Channel.SECURITY,),
        True,
    ),
    RuleInfo("TL-LOG-001", "Event log cleared", Severity.HIGH, (Channel.SECURITY, Channel.SYSTEM)),
    RuleInfo(
        "TL-PROC-001",
        "Process started from Temp or Public",
        Severity.MEDIUM,
        (Channel.SECURITY,),
        True,
    ),
    RuleInfo("TL-PS-001", "Encoded PowerShell command", Severity.HIGH, (Channel.SECURITY,), True),
    RuleInfo("TL-DEF-001", "Defender protection disabled", Severity.HIGH, (Channel.DEFENDER,)),
    RuleInfo("TL-POL-001", "Audit policy changed", Severity.HIGH, (Channel.SECURITY,)),
)


@dataclass(frozen=True, slots=True)
class RuleCoverage:
    rule: RuleInfo
    state: RuleState
    reason: str | None  # set when blind


_REASONS = {
    CollectorHealth.ACCESS_DENIED: "The agent may not read the {} log",
    CollectorHealth.AUDIT_DISABLED: "Windows audit policy does not log these events",
    CollectorHealth.ERROR: "The {} collector reports an error",
}


def _channels(collector_name: str) -> Iterable[Channel]:
    name = collector_name.lower()
    # Named channels first: "eventlog_security" is the Security log only.
    named = [channel for channel in Channel if channel.value.lower() in name]
    if named:
        return named
    return tuple(Channel) if "replay" in name or "eventlog" in name else ()


def _health_by_channel(agent_health: Mapping[str, Any]) -> dict[Channel, CollectorHealth]:
    found: dict[Channel, CollectorHealth] = {}
    for collector in agent_health["collectors"]:
        health = CollectorHealth(collector["health"])
        for channel in _channels(collector["name"]):
            # With two collectors for one channel, a working one is enough.
            if channel not in found or health is CollectorHealth.OK:
                found[channel] = health
    return found


def _can_supply(rule: RuleInfo, health: CollectorHealth) -> bool:
    # A gap means that events were lost earlier. The collector is working again.
    if health in {CollectorHealth.OK, CollectorHealth.GAP}:
        return True
    return health is CollectorHealth.AUDIT_DISABLED and not rule.needs_audit_policy


def rule_coverage(agent_health: Mapping[str, Any] | None) -> list[RuleCoverage]:
    if agent_health is None:
        return [RuleCoverage(rule, RuleState.BLIND, "No heartbeat received yet") for rule in RULES]
    health = _health_by_channel(agent_health)
    result = []
    for rule in RULES:
        seen = [(channel, health[channel]) for channel in rule.channels if channel in health]
        if any(_can_supply(rule, state) for _, state in seen):
            result.append(RuleCoverage(rule, RuleState.ACTIVE, None))
        elif seen:
            channel, state = seen[0]
            reason = _REASONS[state].format(channel.value)
            result.append(RuleCoverage(rule, RuleState.BLIND, reason))
        else:
            names = " or ".join(channel.value for channel in rule.channels)
            reason = f"The agent does not collect the {names} log"
            result.append(RuleCoverage(rule, RuleState.BLIND, reason))
    return result
