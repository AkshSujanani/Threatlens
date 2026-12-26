"""The seven pipeline functions keep the exact signatures that parallel work relies on."""

import inspect
from datetime import UTC, datetime
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.contracts import pipeline
from app.contracts.enums import (
    ConfirmedControl,
    Criticality,
    Exposure,
    FindingSource,
    MlStatus,
    RiskLevel,
    Severity,
)
from app.contracts.pipeline import FindingDraft, RiskBreakdown, RiskInput, RiskResult
from app.core.audit import write_audit
from app.modules.alerts.service import raise_or_update_alert
from app.modules.detection.service import evaluate_rules, record_finding
from app.modules.events.service import enrich
from app.modules.incidents.service import promote_if_needed
from app.modules.risk.service import compute_risk

# mypy checks these assignments, and the test below checks names and order at runtime.
ENRICH: pipeline.Enrich = enrich
EVALUATE_RULES: pipeline.EvaluateRules = evaluate_rules
COMPUTE_RISK: pipeline.ComputeRisk = compute_risk
RECORD_FINDING: pipeline.RecordFinding = record_finding
RAISE_OR_UPDATE_ALERT: pipeline.RaiseOrUpdateAlert = raise_or_update_alert
PROMOTE_IF_NEEDED: pipeline.PromoteIfNeeded = promote_if_needed
WRITE_AUDIT: pipeline.WriteAudit = write_audit

DEVICE = UUID("0198f3a0-0000-7000-8000-000000000001")


@pytest.mark.parametrize(
    ("function", "protocol"),
    [
        (enrich, pipeline.Enrich),
        (evaluate_rules, pipeline.EvaluateRules),
        (compute_risk, pipeline.ComputeRisk),
        (record_finding, pipeline.RecordFinding),
        (raise_or_update_alert, pipeline.RaiseOrUpdateAlert),
        (promote_if_needed, pipeline.PromoteIfNeeded),
        (write_audit, pipeline.WriteAudit),
    ],
)
def test_signature_is_frozen(function: object, protocol: type) -> None:
    assert callable(function)
    expected = inspect.signature(protocol.__call__)
    parameters = [p for name, p in expected.parameters.items() if name != "self"]
    assert inspect.signature(function) == expected.replace(parameters=parameters)


def test_keys() -> None:
    now = datetime.now(UTC)
    draft = FindingDraft(
        source=FindingSource.RULE,
        rule_id="TL-LOG-001",
        model_version_id=None,
        device_id=DEVICE,
        entity=pipeline.NO_ENTITY,
        trigger_event_id="e1",
        severity=Severity.HIGH,
        confidence=0.95,
        anomaly_score=None,
        title="Audit log cleared",
        evidence={},
        attack_techniques=("T1685.005",),
        first_seen=now,
        last_seen=now,
        event_pks=(1,),
    )
    assert draft.group_key == f"TL-LOG-001:{DEVICE}:-"
    assert draft.dedup_key == f"TL-LOG-001:{DEVICE}:-:e1"
    assert pipeline.make_group_key(None, DEVICE, "-") == f"ML:{DEVICE}:-"


def test_risk_factors_are_json_safe_and_strict() -> None:
    inputs = RiskInput(
        rule_id="TL-LOG-001",
        severity=Severity.HIGH,
        rule_confidence=0.95,
        p=None,
        ml_status=MlStatus.PENDING,
        verified_relationships=0,
        inferred_relationships=0,
        criticality=Criticality.MEDIUM,
        exposure=Exposure.INTERNAL,
        confirmed_controls=(ConfirmedControl.MFA,),
    )
    # TL-LOG-001 on a default asset: 71.25 rule points, 57.0 after context.
    breakdown = RiskBreakdown(rule=71.25, anomaly=0, relationships=0, context=-14.25, mitigation=0)
    result = RiskResult(
        risk_version=pipeline.RISK_VERSION,
        score=57.0,
        level=RiskLevel.HIGH,
        breakdown=breakdown,
        inputs=inputs,
    )
    factors = result.factors()
    assert set(factors) == {"inputs", "breakdown"}
    assert factors["inputs"]["confirmed_controls"] == ["mfa"]
    assert sum(factors["breakdown"].values()) == result.score
    with pytest.raises(ValidationError):
        RiskInput.model_validate({**inputs.model_dump(), "p": 1.5})
