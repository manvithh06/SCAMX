"""Explanation generation and its grounding guarantees."""
from __future__ import annotations

import asyncio

from app.db.models.enums import EvidenceKind, EvidenceSource, Severity, Verdict
from app.services.explainer import (
    _FORBIDDEN_CLAIM_TOKENS,
    Explanation,
    _validate_against_evidence,
    build_deterministic,
    explain,
)
from app.services.risk_engine import Evidence, assess


def _dangerous():
    evidence = [
        Evidence(
            code="domain.brand_token_mismatch",
            label="Hostname borrows the State Bank of India name",
            detail="The brand token 'sbi' appears in the hostname.",
            severity=Severity.HIGH,
            weight=32.0,
            kind=EvidenceKind.OBSERVATION,
            source=EvidenceSource.PARSER,
            family="brand_impersonation",
        ),
        Evidence(
            code="url.suspicious_tld",
            label="Top-level domain '.tk' is heavily abused",
            detail="Free registration.",
            severity=Severity.LOW,
            weight=7.0,
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.HEURISTIC,
            family="url_hosting",
        ),
        Evidence(
            code="model.url_phishing_flag",
            label="Machine-learning model flags this URL's structure",
            detail="Scored above threshold.",
            severity=Severity.HIGH,
            weight=35.0,
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.ML_MODEL,
            family="model",
        ),
    ]
    return assess(evidence, model_confidence=0.98, heuristic_only=False)


def test_deterministic_explanation_is_produced_without_any_api_key():
    """The default path must be complete, not a stub."""
    explanation = build_deterministic(
        _dangerous(), scan_type="url", subject_label="the link sbi-kyc.tk"
    )
    assert explanation.generated_by == "deterministic"
    assert explanation.summary
    assert explanation.suspicious_indicators
    assert explanation.recommended_actions
    assert explanation.uncertainty


def test_headline_prefers_an_observation_over_a_model_score():
    """A concrete, checkable fact is more useful than 'the model said so'."""
    explanation = build_deterministic(
        _dangerous(), scan_type="url", subject_label="the link sbi-kyc.tk"
    )
    assert "borrows" in explanation.suspicious_indicators[0]


def test_observations_and_inferences_are_separated():
    explanation = build_deterministic(
        _dangerous(), scan_type="url", subject_label="the link"
    )
    supporting = " ".join(explanation.supporting_evidence)
    factors = " ".join(explanation.risk_factors)
    assert "brand token" in supporting          # observation
    assert "Free registration" in factors or "abused" in factors  # inference


def test_explanation_always_states_the_passive_analysis_limitation():
    explanation = build_deterministic(
        _dangerous(), scan_type="url", subject_label="the link"
    )
    assert any("does not visit links" in u for u in explanation.uncertainty)


def test_safe_verdict_summary_is_not_self_contradictory():
    """Regression: 'no indicators found' followed by 'the clearest problem is'."""
    minor = [
        Evidence(
            code="model.text_bulk_only",
            label="Reads as bulk messaging, but no fraud cues were found",
            detail="Marketing-shaped.",
            severity=Severity.LOW,
            weight=6.0,
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.ML_MODEL,
            family="model",
        ),
        Evidence(
            code="text.opt_out_present",
            label="Contains a standard opt-out footer",
            detail="Has STOP instructions.",
            severity=Severity.INFO,
            weight=-8.0,
            kind=EvidenceKind.OBSERVATION,
            source=EvidenceSource.HEURISTIC,
            family="benign_text",
        ),
    ]
    result = assess(minor)
    assert result.verdict == Verdict.SAFE
    summary = build_deterministic(
        result, scan_type="sms", subject_label="this message"
    ).summary
    assert "clearest problem" not in summary.lower()


def test_insufficient_evidence_explanation_asks_for_more_input():
    result = assess([], insufficient=True, insufficient_reason="Could not parse the URL.")
    explanation = build_deterministic(
        result, scan_type="url", subject_label="the submitted text"
    )
    assert "not enough" in explanation.summary.lower()
    assert any("submit" in a.lower() for a in explanation.recommended_actions)


def test_llm_output_claiming_an_external_lookup_is_rejected():
    """The validator is the guard against hallucinated enrichment."""
    assessment = _dangerous()
    fabricated = Explanation(
        summary="This domain was registered 3 days ago according to WHOIS records.",
        generated_by="llm:test",
    )
    reason = _validate_against_evidence(fabricated, assessment)
    assert reason is not None
    assert "whois" in reason.lower()


def test_llm_output_grounded_in_evidence_is_accepted():
    assessment = _dangerous()
    grounded = Explanation(
        summary="The hostname borrows the State Bank of India name on a .tk domain.",
        suspicious_indicators=["Hostname borrows a bank's name"],
        generated_by="llm:test",
    )
    assert _validate_against_evidence(grounded, assessment) is None


def test_empty_llm_summary_is_rejected():
    assert _validate_against_evidence(
        Explanation(summary="   ", generated_by="llm:test"), _dangerous()
    )


def test_forbidden_tokens_cover_the_enrichment_we_never_perform():
    joined = " ".join(_FORBIDDEN_CLAIM_TOKENS)
    for expected in ("whois", "virustotal", "blocklist", "hosted in"):
        assert expected in joined


def test_explain_falls_back_to_deterministic_when_llm_not_configured():
    result = asyncio.run(
        explain(_dangerous(), scan_type="url", subject_label="the link sbi-kyc.tk")
    )
    assert result.generated_by == "deterministic"
