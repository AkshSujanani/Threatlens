"""Small, validated Sigma dialect. Only reviewed local YAML is loaded."""

import logging
from datetime import UTC, date, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.contracts.enums import Severity
from app.contracts.events import Category

ROOT = Path(__file__).parent
type Scalar = str | int | bool | None
type Selection = dict[str, Scalar | list[Scalar]]


class StrictLoader(yaml.SafeLoader):
    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are forbidden")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = {}
        for key, value in node.value:
            name = self.construct_object(key, deep=deep)
            if not isinstance(name, str) or name in result:
                raise ValueError(f"Invalid or duplicate key: {name}")
            result[name] = self.construct_object(value, deep=deep)
        return result


def read_yaml(path: Path) -> Any:
    data = path.read_bytes()
    if len(data) > 65536:
        raise ValueError("YAML exceeds 64 KiB")
    loader = StrictLoader(data)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def field(data: dict[str, Any], path: str) -> Any:
    value: Any = data
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def compare(value: Any, expected: Scalar, op: str) -> bool:
    if expected is None:
        return value is None
    if isinstance(value, str) and isinstance(expected, str):
        value, expected = value.casefold(), expected.casefold()
        if op == "contains":
            return expected in value
        if op == "startswith":
            return bool(value.startswith(expected))
        if op == "endswith":
            return bool(value.endswith(expected))
    return bool(not op and type(value) is type(expected) and value == expected)


def matches(data: dict[str, Any], selection: Selection) -> bool:
    for name, expected in selection.items():
        path, *mods = name.split("|")
        op = next((m for m in mods if m != "all"), "")
        values = expected if isinstance(expected, list) else [expected]
        check = all if "all" in mods else any
        if not check(compare(field(data, path), v, op) for v in values):
            return False
    return True


def condition(expression: str, selections: dict[str, bool]) -> bool:
    """Recursive descent with not > and > or precedence. Consume both operands."""
    tokens = expression.replace("(", " ( ").replace(")", " ) ").split()[::-1]

    def atom() -> bool:
        term = tokens.pop()
        if term == "not":
            return not atom()
        if term == "(":
            result = disjunction()
            if tokens.pop() != ")":
                raise ValueError("Expected closing parenthesis")
            return result
        if term in {"1", "all"} and tokens.pop() == "of":
            pattern = tokens.pop()
            choices = [
                v for k, v in selections.items() if pattern == "them" or fnmatchcase(k, pattern)
            ]
            if not choices:
                raise ValueError("No matching selections")
            return (any if term == "1" else all)(choices)
        return selections[term]

    def conjunction() -> bool:
        result = atom()
        while tokens and tokens[-1] == "and":
            tokens.pop()
            result = atom() and result
        return result

    def disjunction() -> bool:
        result = conjunction()
        while tokens and tokens[-1] == "or":
            tokens.pop()
            result = conjunction() or result
        return result

    try:
        result = disjunction()
    except (KeyError, IndexError) as exc:
        raise ValueError("Invalid condition") from exc
    if tokens:
        raise ValueError("Unexpected condition tokens")
    return result


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Correlation(Strict):
    type: Literal["event_count", "value_count", "temporal_ordered"]
    minutes: int = Field(gt=0, le=30)
    threshold: int = Field(default=1, ge=1)
    distinct: str | None = None
    follows: str | None = None
    generate: bool = True

    @model_validator(mode="after")
    def check(self) -> Correlation:
        if (self.type == "value_count") != bool(self.distinct):
            raise ValueError("value_count requires a distinct field")
        if (self.type == "temporal_ordered") != bool(self.follows):
            raise ValueError("temporal_ordered requires a preceding rule")
        return self


def check_path(path: str) -> None:
    if not path or path.startswith(("synthetic", "device.kind")):
        raise ValueError("Invalid detector field")


class Rule(Strict):
    id: str
    title: str
    category: Category
    level: Severity
    confidence: float = Field(ge=0, le=1)
    attack: list[str]
    entity: list[str]
    selections: dict[str, Selection] = Field(min_length=1)
    condition: str
    correlation: Correlation | None = None

    @model_validator(mode="after")
    def check(self) -> Rule:
        for path in self.entity:
            check_path(path)
        if self.correlation and self.correlation.distinct:
            check_path(self.correlation.distinct)
        for selection in self.selections.values():
            if not selection:
                raise ValueError("Empty selection")
            for name, values in selection.items():
                path, *mods = name.split("|")
                check_path(path)
                if (
                    set(mods) - {"contains", "startswith", "endswith", "all"}
                    or len(set(mods)) != len(mods)
                    or len(set(mods) - {"all"}) > 1
                    or values == []
                ):
                    raise ValueError(f"Invalid modifier or values: {name}")
        condition(self.condition, dict.fromkeys(self.selections, False))
        return self

    def matches(self, data: dict[str, Any]) -> bool:
        return self.category == data.get("category") and condition(
            self.condition, {k: matches(data, v) for k, v in self.selections.items()}
        )


class ExceptionEntry(Strict):
    rule_id: str
    conditions: Selection = Field(min_length=1)
    reason: str = Field(min_length=1)
    author: str = Field(min_length=1)
    expiry: date

    @model_validator(mode="after")
    def exact(self) -> ExceptionEntry:
        for k, v in self.conditions.items():
            check_path(k)
            if "|" in k or isinstance(v, list) or v is None or v == "":
                raise ValueError("Only exact allowlist conditions are supported")
        return self


def load_rules(directory: Path) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    for path in sorted(directory.glob("*.yaml")):
        rule = Rule.model_validate(read_yaml(path))
        if rule.id in rules:
            raise ValueError("Duplicate rule ID")
        rules[rule.id] = rule
    for rule in rules.values():
        if rule.correlation and rule.correlation.follows:
            prior = rules.get(rule.correlation.follows)
            if not prior or prior.entity != rule.entity or not prior.correlation:
                raise ValueError("Invalid sequence reference")
    return rules


RULES = load_rules(ROOT / "rules")


def load_allowlist(path: Path, today: date) -> list[ExceptionEntry]:
    entries = []
    raw = read_yaml(path)
    if not isinstance(raw, list):
        raise ValueError("Expected a list")
    for item in raw:
        entry = ExceptionEntry.model_validate(item)
        if entry.rule_id not in RULES or entry.expiry > today + timedelta(days=90):
            raise ValueError("Invalid rule or expiry beyond 90 days")
        if entry.expiry <= today:
            logging.getLogger(__name__).warning("Expired allowlist entry for %s", entry.rule_id)
            continue
        entries.append(entry)
    return entries


ALLOWLIST = load_allowlist(ROOT / "allowlist.yaml", datetime.now(UTC).date())
