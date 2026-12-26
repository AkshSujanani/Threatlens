"""Risk formula. Phase 1 (pipeline) implements it."""

from app.contracts.pipeline import RiskInput, RiskResult


def compute_risk(x: RiskInput) -> RiskResult:
    raise NotImplementedError
