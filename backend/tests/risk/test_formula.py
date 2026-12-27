from itertools import product
from typing import Any

import pytest

from app.contracts.enums import Criticality, Exposure, Severity
from app.contracts.pipeline import RiskInput
from app.modules.risk.service import compute_risk


def inputs(**values: Any) -> RiskInput:
    return RiskInput.model_validate(
        {
            "rule_id": "TL-AUTH-001",
            "severity": "medium",
            "rule_confidence": 0.8,
            "p": None,
            "ml_status": "ready",
            "verified_relationships": 0,
            "inferred_relationships": 0,
            "criticality": "medium",
            "exposure": "internal",
            "confirmed_controls": [],
        }
        | values
    )


@pytest.mark.parametrize(
    ("x", "score", "level"),
    [
        (inputs(p=0.97, confirmed_controls=["lockout_policy"]), 40.9, "MEDIUM"),
        (
            inputs(
                rule_id="TL-AUTH-003",
                severity="high",
                rule_confidence=0.85,
                p=0.99,
                verified_relationships=2,
                inferred_relationships=1,
                criticality="high",
                exposure="internet",
            ),
            84.1,
            "CRITICAL",
        ),
        (
            inputs(
                rule_id=None,
                severity=None,
                rule_confidence=0,
                p=1.0,
                criticality="critical",
                exposure="internet",
            ),
            48.0,
            "MEDIUM",
        ),
        (
            inputs(
                rule_id="TL-LOG-001",
                severity="high",
                rule_confidence=0.95,
                ml_status="unavailable",
                confirmed_controls=["mfa"],
            ),
            57.0,
            "HIGH",
        ),
        (
            inputs(
                rule_id="TL-ACCT-001",
                rule_confidence=0.7,
                criticality="low",
                exposure="isolated",
                ml_status="pending",
            ),
            21.0,
            "LOW",
        ),
    ],
)
def test_worked(x: RiskInput, score: float, level: str) -> None:
    result = compute_risk(x)
    assert result.risk_version == "1" and result.level == level and result.score == score
    assert round(sum(result.breakdown.model_dump().values()), 1) == score


def test_rounding_and_zero() -> None:
    assert compute_risk(inputs(rule_confidence=0.6249)).level == "MEDIUM"
    assert compute_risk(inputs(rule_confidence=0, verified_relationships=9, p=0.90)).score == 0
    assert compute_risk(inputs(rule_confidence=0, p=1.0, ml_status="provisional")).score == 24


def test_monotone_grid() -> None:
    scores: dict[tuple[int, ...], float] = {}
    for point in product(*(range(n) for n in (6, 3, 6, 3, 4, 4, 3, 3))):
        s, c, p, m, k, crit, exp, control = point
        v, i = [(0, 0), (0, 1), (1, 0), (2, 1)][k]
        x = inputs(
            severity=[None, *Severity][s],
            rule_confidence=[0, 0.8, 1][c],
            p=[None, 0.9, 0.91, 0.97, 0.99, 1][p],
            ml_status=["unavailable", "provisional", "ready"][m],
            verified_relationships=v,
            inferred_relationships=i,
            criticality=list(Criticality)[crit],
            exposure=list(Exposure)[exp],
            confirmed_controls=["lockout_policy", "mfa"][:control],
        )
        result = compute_risk(x)
        assert 0 <= result.score <= 100
        assert abs(sum(result.breakdown.model_dump().values()) - result.score) <= 0.05000001
        for j, index in enumerate(point):
            if index:
                prev = scores[(*point[:j], index - 1, *point[j + 1 :])]
                assert result.score <= prev if j == 7 else result.score >= prev
        scores[point] = result.score
    assert len(scores) == 46656
