"""Risk engine integrity properties.

These are the tests that matter most. They encode the guarantees the product
makes: a model cannot escalate alone, contradictory evidence does not produce a
confident answer, and absence of signal is reported as such.
"""
from __future__ import annotations

import pytest

from app.db.models.enums import EvidenceKind, EvidenceSource, Severity, Verdict
from app.services.risk_engine import (
    MIN_FAMILIES_FOR_DANGEROUS,
    MODEL_CAP,
    SUSPICIOUS_MAX,
    Evidence,
    assess,
    model_evidence_for_text,
    model_evidence_for_url,
)


def ev(weight: float, severity: str = Severity.HIGH, source: str = EvidenceSource.PARSER,
       family: str = "url_structure", code: str = "t.test") -> Evidence:
    return Evidence(
        code=code, label=f"Signal {code}", detail="detail", severity=severity,
        weight=weight, kind=EvidenceKind.OBSERVATION, source=source, family=family,
    )


# --- The central guarantee -------------------------------------------------
def test_model_alone_cannot_reach_dangerous():
    """A model with ~82% precision must not be able to escalate by itself."""
    evidence = [model_evidence_for_url(1.0, 0.5572, "url-hgb")]
    result = assess(evidence, model_confidence=1.0, heuristic_only=False)
    assert result.risk_score <= MODEL_CAP
    assert result.verdict != Verdict.DANGEROUS


def test_model_cap_is_below_the_dangerous_band():
    """Structural proof of the above, independent of any particular input."""
    assert MODEL_CAP <= SUSPICIOUS_MAX


def test_model_plus_independent_observation_can_reach_dangerous():
    evidence = [
        model_evidence_for_url(1.0, 0.5572, "url-hgb"),
        ev(32.0, family="brand_impersonation", code="domain.brand_token_mismatch"),
    ]
    result = assess(evidence, model_confidence=1.0, heuristic_only=False)
    assert result.verdict == Verdict.DANGEROUS
    assert len({e.family for e in result.risk_evidence}) >= MIN_FAMILIES_FOR_DANGEROUS


def test_single_family_is_capped_at_suspicious():
    """One family cannot escalate however heavy its evidence.

    The weight here is deliberately well past the DANGEROUS band so the test
    exercises the corroboration gate rather than a family cap - with a capped
    family the score never reaches 60 and the gate is never consulted.
    """
    evidence = [ev(80.0, code="x.single", family="uncapped_test_family")]
    result = assess(evidence)
    assert result.risk_score >= 60, "evidence must reach the DANGEROUS band first"
    assert result.verdict == Verdict.SUSPICIOUS
    assert any("two separate categories" in limit for limit in result.limitations)


def test_a_capped_family_cannot_reach_the_dangerous_band_alone():
    """Six views of one underlying fact stay well below escalation."""
    evidence = [ev(30.0, code=f"u.{i}", family="url_structure") for i in range(6)]
    result = assess(evidence)
    assert result.risk_score == 30
    assert result.verdict == Verdict.SUSPICIOUS


def test_inference_only_evidence_cannot_escalate():
    """A verdict this severe must rest on at least one checkable fact."""
    evidence = [
        Evidence(
            code=f"guess.{i}",
            label="An interpretation",
            detail="",
            severity=Severity.HIGH,
            weight=40.0,
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.HEURISTIC,
            family=f"fam{i}",
        )
        for i in range(3)
    ]
    result = assess(evidence)
    assert result.verdict == Verdict.SUSPICIOUS
    assert any("directly observed fact" in limit for limit in result.limitations)


def test_multiple_independent_families_with_an_observation_can_escalate():
    """The rule engine is one `source` but many independent patterns.

    Counting sources treated four distinct findings as one and capped
    text-only scams - the ones carrying no link to corroborate - at
    SUSPICIOUS even when every lever of the scam was present.
    """
    evidence = [
        ev(20.0, family="text_isolation", code="text.secrecy_instruction"),
        ev(18.0, family="text_pressure", code="text.threat_consequence"),
        ev(16.0, family="text_payment", code="text.payment_demand"),
        ev(16.0, family="scam_category", code="category.digital_arrest"),
    ]
    result = assess(evidence)
    assert result.verdict == Verdict.DANGEROUS
    assert len({e.family for e in result.risk_evidence}) >= MIN_FAMILIES_FOR_DANGEROUS


# --- Contradictory evidence ------------------------------------------------
def test_conflict_caps_dangerous_down_to_suspicious():
    evidence = [
        ev(40.0, family="brand_impersonation"),
        ev(35.0, source=EvidenceSource.ML_MODEL, family="model"),
        ev(-30.0, severity=Severity.INFO, family="benign_allowlist", code="b.allow"),
    ]
    result = assess(evidence)
    assert result.conflicting_signals is True
    assert result.verdict == Verdict.SUSPICIOUS


def test_conflict_raises_safe_up_to_suspicious():
    """Conflict means 'unknown' - benign weights out-summing risk is not an all-clear."""
    evidence = [
        ev(30.0, severity=Severity.HIGH, family="brand_impersonation"),
        ev(-60.0, severity=Severity.INFO, family="benign_allowlist", code="b.allow"),
    ]
    result = assess(evidence)
    assert result.conflicting_signals is True
    assert result.verdict == Verdict.SUSPICIOUS


def test_minor_noise_does_not_trip_the_conflict_gate():
    evidence = [
        ev(4.0, severity=Severity.LOW),
        ev(-3.0, severity=Severity.INFO, family="benign_text", code="b.minor"),
    ]
    assert assess(evidence).conflicting_signals is False


# --- Insufficient evidence -------------------------------------------------
def test_insufficient_evidence_is_distinct_from_safe():
    result = assess([], insufficient=True, insufficient_reason="Could not parse.")
    assert result.verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert result.verdict != Verdict.SAFE
    assert result.risk_score == 0


def test_no_evidence_at_all_is_safe_with_zero_score():
    result = assess([])
    assert result.verdict == Verdict.SAFE
    assert result.risk_score == 0


# --- Scoring mechanics -----------------------------------------------------
def test_family_caps_prevent_double_counting():
    """Six url_structure oddities are usually one underlying fact."""
    evidence = [ev(20.0, family="url_structure", code=f"u.{i}") for i in range(6)]
    result = assess(evidence)
    assert result.score_breakdown["url_structure"] == 30.0  # the declared cap


def test_out_of_distribution_text_model_does_not_argue_for_safety():
    """The model has never seen a UPI or digital-arrest lure.

    Letting it pull the score down for a pattern it cannot represent would be
    worse than ignoring it.
    """
    item = model_evidence_for_text(0.28, has_fraud_category=True)
    assert item.weight == 0.0
    assert "never trained on" in item.detail

    # With no fraud cues it may still argue mildly for safety.
    assert model_evidence_for_text(0.28, has_fraud_category=False).weight < 0


def test_benign_evidence_reduces_the_score():
    risky = assess([ev(50.0, family="text_pressure")]).risk_score
    softened = assess(
        [
            ev(50.0, family="text_pressure"),
            ev(-20.0, severity=Severity.INFO, family="benign_text", code="b.x"),
        ]
    ).risk_score
    assert softened < risky


def test_score_is_clamped_to_range():
    assert assess([ev(500.0, family="a"), ev(500.0, family="b")]).risk_score == 100
    assert assess([ev(-500.0, severity=Severity.INFO, family="benign_text")]).risk_score == 0


def test_score_breakdown_is_auditable():
    result = assess([ev(30.0, family="url_structure")])
    assert "_total" in result.score_breakdown
    assert "_score" in result.score_breakdown
    assert result.score_breakdown["url_structure"] == 30.0


def test_risk_score_and_model_confidence_stay_separate():
    result = assess([ev(30.0)], model_confidence=0.93, model_name="m", heuristic_only=False)
    assert result.model_confidence == 0.93
    assert result.risk_score != 93


def test_heuristic_only_is_flagged_when_no_model_ran():
    assert assess([ev(10.0)], heuristic_only=True).heuristic_only is True


# --- Model evidence shaping -------------------------------------------------
@pytest.mark.parametrize("probability", [0.0, 0.2, 0.5])
def test_url_model_below_threshold_argues_mildly_for_safety(probability):
    item = model_evidence_for_url(probability, 0.5572, "url-hgb")
    assert item.weight < 0
    assert item.weight >= -8.0


def test_url_model_weight_never_exceeds_the_cap():
    assert model_evidence_for_url(1.0, 0.5572, "url-hgb").weight <= MODEL_CAP


def test_text_model_high_spam_without_fraud_cues_is_weighted_low():
    """P(spam) is not P(fraud): marketing must not be escalated."""
    item = model_evidence_for_text(0.97, has_fraud_category=False)
    assert item.weight <= 10.0
    assert "no fraud cues" in item.label.lower()


def test_text_model_high_spam_with_fraud_cues_corroborates():
    corroborating = model_evidence_for_text(0.97, has_fraud_category=True)
    alone = model_evidence_for_text(0.97, has_fraud_category=False)
    assert corroborating.weight > alone.weight


def test_text_model_states_it_measures_bulk_not_fraud():
    detail = model_evidence_for_text(0.9, has_fraud_category=True).detail.lower()
    assert "not whether it is fraud" in detail or "not whether" in detail
