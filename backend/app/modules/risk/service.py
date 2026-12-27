"""Version 1. Keep unrounded contributions for explanations and round only for banding."""

from app.contracts.enums import RiskLevel
from app.contracts.pipeline import RISK_VERSION, RiskBreakdown, RiskInput, RiskResult

SEV = {"informational": 0.10, "low": 0.25, "medium": 0.50, "high": 0.75, "critical": 0.95}
CRIT = {"low": 0.0, "medium": 0.5, "high": 0.75, "critical": 1.0}
EXP = {"isolated": 0.0, "internal": 0.5, "internet": 1.0}
ML_CONF = {"ready": 0.8, "provisional": 0.5}
WEIGHTS = {
    "anomaly": 0.6,
    "verified": 0.25,
    "inferred": 0.10,
    "base": 0.60,
    "criticality": 0.25,
    "exposure": 0.15,
    "lockout_policy": 0.15,
    "mfa": 0.15,
}


def band(score: float) -> RiskLevel:
    if score < 25:
        return RiskLevel.LOW
    if score < 50:
        return RiskLevel.MEDIUM
    if score < 75:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def compute_risk(x: RiskInput) -> RiskResult:
    return weighted_risk(x, WEIGHTS)


def weighted_risk(x: RiskInput, weights: dict[str, float]) -> RiskResult:
    """Offline sensitivity runs may perturb one weight at a time."""
    anomaly = min(1.0, max(0.0, ((x.p or 0.0) - 0.90) / 0.10))
    r = SEV[x.severity] * x.rule_confidence if x.severity else 0.0
    a = weights["anomaly"] * anomaly * ML_CONF.get(x.ml_status, 0.0)
    k = (
        min(
            0.50,
            weights["verified"] * x.verified_relationships
            + weights["inferred"] * x.inferred_relationships,
        )
        if r or a
        else 0.0
    )
    likelihood = 1 - (1 - r) * (1 - a) * (1 - k)
    context = min(
        1.0,
        weights["base"]
        + weights["criticality"] * CRIT[x.criticality]
        + weights["exposure"] * EXP[x.exposure],
    )
    mitigation = 0.0
    if x.rule_id and x.rule_id.startswith("TL-AUTH-"):
        mitigation = min(0.40, sum(weights[c] for c in set(x.confirmed_controls)))
    points = 100 * likelihood * context
    score = round(points * (1 - mitigation), 1)
    return RiskResult(
        risk_version=RISK_VERSION,
        score=score,
        level=band(score),
        inputs=x,
        breakdown=RiskBreakdown(
            rule=100 * r,
            anomaly=100 * (1 - r) * a,
            relationships=100 * (1 - r) * (1 - a) * k,
            context=100 * likelihood * (context - 1),
            mitigation=-points * mitigation,
        ),
    )
