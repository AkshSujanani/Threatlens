from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import rsigma
import yaml
from sigma.conditions import ConditionAND, ConditionOR
from sigma.rule import SigmaRule
from sigma.types import SigmaBool, SigmaString

from app.contracts.events import Event
from app.contracts.pipeline import CorrelationState, DeviceContext, EnrichedEvent
from app.modules.detection.rules import (
    RULES,
    Rule,
    condition,
    field,
    load_allowlist,
    matches,
    read_yaml,
)
from app.modules.detection.service import evaluate_rules
from tests.test_event_contracts import valid_event, valid_events

NOW = datetime(2025, 1, 1, tzinfo=UTC)
DEVICE = DeviceContext.model_validate(
    {
        "id": uuid4(),
        "hostname": "host",
        "platform": "windows",
        "kind": "endpoint",
        "criticality": "medium",
        "exposure": "internal",
        "confirmed_controls": [],
        "utc_offset_minutes": 0,
    }
)


def row(code: str, pk: int, seconds: int, **changes: Any) -> EnrichedEvent:
    raw = (
        valid_event(code)
        | {"event_id": uuid4(), "occurred_at": NOW + timedelta(seconds=seconds)}
        | changes
    )
    return EnrichedEvent(
        id=pk, received_at=NOW + timedelta(days=7), device=DEVICE, event=Event.model_validate(raw)
    )


def oracle(node: Any, data: dict[str, Any]) -> bool:
    """Evaluate pySigma's compiled condition tree independently of the custom matcher."""
    if isinstance(node, ConditionAND | ConditionOR):
        return (all if isinstance(node, ConditionAND) else any)(oracle(n, data) for n in node.args)
    actual = field(data, node.field)
    if isinstance(node.value, SigmaString):
        return isinstance(actual, str) and fnmatchcase(
            actual.casefold(), str(node.value).casefold()
        )
    if isinstance(node.value, SigmaBool):
        return actual is node.value.boolean
    return bool(actual == node.value.number)


@pytest.mark.parametrize("rule", RULES.values(), ids=lambda r: r.id)
def test_oracles(rule: Rule) -> None:
    document = {
        "title": rule.title,
        "logsource": {"product": "windows"},
        "detection": {**rule.selections, "condition": rule.condition},
    }
    parsed = SigmaRule.from_dict(document).detection.parsed_condition[0].parsed
    rust = rsigma.Engine()
    rust.add_yaml(yaml.safe_dump(document))
    seen = set()
    for raw in valid_events():
        relevant = raw["category"] == rule.category
        hit = rule.matches(raw)
        assert hit == (relevant and bool(rust.evaluate(raw))) == (relevant and oracle(parsed, raw))
        seen.add(hit)
    assert seen == {True, False}


def test_attack() -> None:
    assert len(RULES) == 12
    assert {tech for r in RULES.values() for tech in r.attack} == {
        "T1110.001",
        "T1110.003",
        "T1110",
        "T1078",
        "T1136.001",
        "T1098.007",
        "T1543.003",
        "T1053.005",
        "T1685.005",
        "T1204.002",
        "T1059.001",
        "T1027.010",
        "T1685",
        "T1685.001",
    }


def test_temporal() -> None:
    state = CorrelationState()
    failures = [row("4625", i, i * 30) for i in range(10)]
    assert not evaluate_rules(failures[:9], state)
    assert not evaluate_rules([row("4624", 11, 280)], state)
    result = evaluate_rules([failures[9]], state)
    assert [d.rule_id for d in result] == ["TL-AUTH-001", "TL-AUTH-003"]
    assert result[0].event_pks == tuple(range(10))
    assert not evaluate_rules([row("4624", 12, 1171)], state)
    assert not evaluate_rules(
        failures, CorrelationState(watermarks={DEVICE.id: NOW + timedelta(minutes=30)})
    )
    assert not evaluate_rules(
        [row("4625", i, 0, target_user={"name": str(i)}) for i in range(4)], state
    )


def test_distinct_and_late() -> None:
    state = CorrelationState()
    spray = [row("4625", i, i, target_user={"name": str(i)}) for i in range(5)]
    assert not evaluate_rules(spray[:4], state)
    assert evaluate_rules(spray[4:], state)[0].rule_id == "TL-AUTH-002"
    future = row("4625", 10, 10 * 86400)
    evaluate_rules([future], state)
    assert state.watermarks[DEVICE.id] == future.received_at + timedelta(minutes=5)


def test_selectors_and_synthetic_independence() -> None:
    assert condition(
        "1 of select* and not (filter or other)", {"select": True, "filter": False, "other": False}
    )
    assert matches(
        {"v": "ABCDEF"},
        {"v|startswith": "ab", "v|endswith": "F", "v|contains|all": ["a", "D"], "absent": None},
    )
    assert not matches({"v": 1}, {"v": True})
    one = row("1102", 1, 0)
    two = one.model_copy(update={"event": one.event.model_copy(update={"synthetic": True})})
    assert evaluate_rules([one], CorrelationState()) == evaluate_rules([two], CorrelationState())


@pytest.mark.parametrize("bad", ["x: a\nx: b", "a: &a test\nb: *a", "x" * 65537])
def test_loader(tmp_path: Path, bad: str) -> None:
    file = tmp_path / "bad.yaml"
    file.write_text(bad)
    with pytest.raises(ValueError):
        read_yaml(file)


def test_invalid_rules_and_allowlist(tmp_path: Path) -> None:
    rule = RULES["TL-AUTH-001"].model_dump()
    for overrides in (
        {"extra": 1},
        {"selections": {"selection": {"actor.name|re": "."}}},
        {"correlation": {"type": "unknown", "minutes": 1}},
    ):
        with pytest.raises(ValueError):
            Rule.model_validate(rule | overrides)
    path = tmp_path / "allowlist.yaml"

    def write(days: int) -> None:
        path.write_text(
            yaml.safe_dump(
                [
                    {
                        "rule_id": "TL-AUTH-001",
                        "author": "reviewer",
                        "reason": "kiosk",
                        "conditions": {"device.hostname": "demo"},
                        "expiry": NOW.date() + timedelta(days=days),
                    }
                ]
            )
        )

    write(-1)
    assert not load_allowlist(path, NOW.date())
    write(90)
    assert len(load_allowlist(path, NOW.date())) == 1
    write(91)
    with pytest.raises(ValueError):
        load_allowlist(path, NOW.date())
