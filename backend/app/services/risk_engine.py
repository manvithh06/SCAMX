"""The SCAMX risk engine.

THE SCORING ALGORITHM, IN FULL
==============================

The risk score is a bounded, signed sum of *evidence weights* - not an average
of model probabilities. Averaging unrelated probabilities is meaningless (a 0.9
spam probability and a 0.9 phishing probability are not the same quantity and
their mean measures nothing), and it hides which signal actually drove the
verdict.

    score = clamp(0, 100, 50_scale( sum over families of clamp(family_sum, family_cap) ))

1. **Every signal becomes an Evidence item** with a signed weight. Positive
   weights argue for risk; negative weights argue against it. Benign evidence is
   first-class - a transaction receipt or an opt-out footer can pull a score
   down, which is what stops legitimate messages scoring high on keywords alone.

2. **Weights are grouped into families and each family is capped.** Six
   different URL-structure oddities are usually the same underlying fact, so
   without a cap a single weird-but-harmless URL would out-score a genuine
   credential request. Caps are declared in `FAMILY_CAPS`.

3. **The ML models are one family, capped below the DANGEROUS threshold.** The
   URL model's measured precision is ~0.82 at its tuned threshold, so it can
   contribute at most `MODEL_CAP` (40) - mathematically unable to reach
   DANGEROUS (60) alone. Escalation always requires corroborating evidence from
   a different source. This is the single most important property of this engine.

4. **Verdict bands** are applied to the final score, then two gates can lower
   (never raise) the result:
     - *Corroboration gate*: DANGEROUS requires >= 2 independent sources
       (parser / heuristic / ml_model / ocr / community), otherwise it is
       capped at SUSPICIOUS.
     - *Conflict gate*: when strong risk evidence and strong benign evidence
       coexist, the verdict is capped at SUSPICIOUS and the conflict is
       reported, because we genuinely do not know.

5. **INSUFFICIENT_EVIDENCE is a real outcome**, used when the input could not be
   parsed or carries too little signal to assess. It is not a synonym for SAFE
   and the UI must not present it as one.

`risk_score` and `model_confidence` are reported separately and never merged:
the score is this engine's composite judgement, the confidence is a classifier's
own probability.

CALIBRATION LIMITS
==================
The score is an ordinal ranking aid, not a probability. A 70 does not mean "70%
chance of fraud" - no such likelihood has been measured, and the weights are
expert-assigned rather than fitted. Band boundaries were chosen so that the
labelled demo corpus separates cleanly (see `backend/tests/test_risk_engine.py`)
and are documented here so they can be challenged.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.db.models.enums import EvidenceKind, EvidenceSource, Severity, Verdict

ENGINE_VERSION = "1.0.0"

# --- Band boundaries -------------------------------------------------------
SAFE_MAX = 24          # 0-24    -> SAFE
SUSPICIOUS_MAX = 59    # 25-59   -> SUSPICIOUS
# 60-100 -> DANGEROUS (subject to the corroboration and conflict gates)

# Maximum total contribution per evidence family.
MODEL_CAP = 40.0
FAMILY_CAPS: dict[str, float] = {
    "model": MODEL_CAP,
    "brand_impersonation": 45.0,
    "url_structure": 30.0,
    "url_hosting": 25.0,
    # Social-engineering evidence is split because these are independent
    # levers, not three views of one fact: a threat of consequences, an
    # instruction to stay silent, and a demand for money are separate
    # observations, and a message doing all three is substantially more
    # clearly fraud than one doing any single one. Collapsing them into one
    # capped family under-scored exactly the highest-loss patterns (digital
    # arrest, which uses all three and carries no link to corroborate).
    "text_pressure": 35.0,
    "text_payment": 28.0,
    "text_isolation": 22.0,
    "text_credential": 35.0,
    "scam_category": 30.0,
    # Email evidence is split into three families because they are genuinely
    # independent: a forged sender identity, a deceptive link, and a dangerous
    # attachment are three separate facts, not three views of one. Collapsing
    # them into a single capped family under-counts an email that does all
    # three - which is exactly what a real phishing email does.
    "email_sender_authenticity": 40.0,
    "email_link_deception": 30.0,
    "email_attachment": 25.0,
    # Operator-VERIFIED community reports only (see community_service). Below
    # SAFE_MAX, so a verified report corroborates but cannot flag alone.
    "community": 10.0,
    # Benign families (negative weights); caps act as floors.
    "benign_allowlist": 60.0,
    "benign_text": 30.0,
    "benign_email": 20.0,
    "benign_structure": 20.0,
}

# Minimum independent evidence families required to return DANGEROUS.
#
# Families rather than `source`: the rule engine is a single `source` but many
# independently-authored patterns, so counting sources treated four distinct
# findings as one and capped text-only scams at SUSPICIOUS even when every
# lever of the scam was present. A family is the right unit of independence,
# and the model is its own family - so a classifier still cannot escalate
# alone, which is the property the gate exists to protect.
MIN_FAMILIES_FOR_DANGEROUS = 2

_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
}


@dataclass(slots=True)
class Evidence:
    """One signal, with everything needed to explain and audit it."""

    code: str
    label: str
    detail: str
    severity: str = Severity.INFO
    weight: float = 0.0
    kind: str = EvidenceKind.OBSERVATION
    source: str = EvidenceSource.HEURISTIC
    # Which capped group this belongs to. Unknown families are uncapped.
    family: str = "other"
    matches: tuple[str, ...] = ()

    @property
    def is_benign(self) -> bool:
        return self.weight < 0


@dataclass(slots=True)
class RiskAssessment:
    verdict: str
    risk_score: int
    # The classifier's own probability, kept distinct from risk_score. None when
    # no model ran.
    model_confidence: float | None = None
    model_name: str | None = None
    model_version: str | None = None
    heuristic_only: bool = True

    evidence: list[Evidence] = field(default_factory=list)
    # Short strings naming what actually drove the verdict.
    primary_reasons: list[str] = field(default_factory=list)
    # Things the user should know we could NOT determine.
    limitations: list[str] = field(default_factory=list)
    conflicting_signals: bool = False
    scam_category: str | None = None
    scam_category_label: str | None = None

    # Audit trail of the arithmetic, surfaced in the report's technical panel.
    score_breakdown: dict[str, float] = field(default_factory=dict)
    engine_version: str = ENGINE_VERSION

    @property
    def risk_evidence(self) -> list[Evidence]:
        return [e for e in self.evidence if e.weight > 0]

    @property
    def benign_evidence(self) -> list[Evidence]:
        return [e for e in self.evidence if e.weight < 0]


def model_evidence_for_url(
    probability: float,
    threshold: float,
    model_name: str,
    precision: float | None = None,
    recall: float | None = None,
) -> Evidence:
    """Convert a URL model probability into a capped, honest Evidence item.

    Above the tuned threshold the weight ramps from 12 up to MODEL_CAP; below it
    the model argues mildly *for* safety. The ramp is deliberately sub-linear in
    confidence because the model's probabilities are uncalibrated.

    `precision` and `recall` come from the artifact's own training metadata and
    are quoted back to the user. They are parameters rather than literals so the
    explanation cannot drift out of sync with the shipped model on a retrain -
    stating a stale accuracy figure would be exactly the kind of unsupported
    claim this engine exists to prevent.
    """
    precision_text = (
        f"At this threshold its measured precision on held-out data is "
        f"{precision:.0%}, so this signal needs corroboration before it is "
        f"treated as conclusive."
        if precision is not None
        else (
            "Its measured precision is recorded in /api/v1/models/status; this "
            "signal needs corroboration before it is treated as conclusive."
        )
    )
    miss_text = (
        f"The model misses roughly {1 - recall:.0%} of malicious URLs in testing, "
        "so this is weak reassurance rather than an all-clear."
        if recall is not None
        else (
            "The model misses a substantial share of malicious URLs in testing, "
            "so this is weak reassurance rather than an all-clear."
        )
    )

    if probability >= threshold:
        span = max(1e-6, 1.0 - threshold)
        weight = 12.0 + (MODEL_CAP - 12.0) * min(1.0, (probability - threshold) / span)
        return Evidence(
            code="model.url_phishing_flag",
            label="Machine-learning model flags this URL's structure",
            detail=(
                f"The trained URL classifier scored this {probability:.0%} on its "
                f"malicious-structure scale, above its {threshold:.0%} flagging "
                "threshold. The model judges only the shape of the URL string; it "
                f"has not visited the site. {precision_text}"
            ),
            severity=Severity.MEDIUM if probability < 0.85 else Severity.HIGH,
            weight=round(weight, 2),
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.ML_MODEL,
            family="model",
            matches=(f"p(malicious)={probability:.4f}", f"threshold={threshold:.4f}"),
        )
    # Below threshold: a mild benign pull, never a safety guarantee.
    weight = -8.0 * min(1.0, (threshold - probability) / max(1e-6, threshold))
    return Evidence(
        code="model.url_phishing_below_threshold",
        label="Machine-learning model does not flag this URL's structure",
        detail=(
            f"The trained URL classifier scored this {probability:.0%}, below its "
            f"{threshold:.0%} flagging threshold. {miss_text}"
        ),
        severity=Severity.INFO,
        weight=round(weight, 2),
        kind=EvidenceKind.INFERENCE,
        source=EvidenceSource.ML_MODEL,
        family="model",
        matches=(f"p(malicious)={probability:.4f}",),
    )


def model_evidence_for_text(
    probability: float, has_fraud_category: bool, threshold: float = 0.5
) -> Evidence:
    """Convert the text model's P(spam) into Evidence.

    The model predicts "unsolicited bulk message", not fraud. So a high score
    *with* fraud-category cues is corroborating, while a high score *without*
    them most likely means marketing - and is weighted accordingly. Conflating
    the two is exactly how scam detectors end up flagging every sale SMS.
    """
    if probability < threshold:
        if has_fraud_category:
            # The model is demonstrably out of distribution here: it was trained
            # on 2011-era UK/Singapore SMS and has never seen a UPI collect
            # request, a KYC lure or a digital-arrest script. Letting it argue
            # for safety about a pattern it cannot represent would be worse than
            # ignoring it, so its weight is zeroed and the mismatch is stated.
            return Evidence(
                code="model.text_out_of_distribution",
                label="Text model does not recognise this pattern",
                detail=(
                    f"The text classifier scored this {probability:.0%} on its spam "
                    "scale, below its threshold - but rule-based cues identify a "
                    "known scam pattern it was never trained on. Its training "
                    "corpus contains no UPI, KYC or law-enforcement-impersonation "
                    "lures, so this disagreement carries no weight either way."
                ),
                severity=Severity.INFO,
                weight=0.0,
                kind=EvidenceKind.INFERENCE,
                source=EvidenceSource.ML_MODEL,
                family="context",
                matches=(f"p(spam)={probability:.4f}",),
            )

        weight = -6.0 * min(1.0, (threshold - probability) / max(1e-6, threshold))
        return Evidence(
            code="model.text_below_threshold",
            label="Message does not read as bulk/unsolicited messaging",
            detail=(
                f"The text classifier scored this {probability:.0%} on its "
                "spam scale, below its 50% threshold. It reads more like ordinary "
                "person-to-person or transactional messaging."
            ),
            severity=Severity.INFO,
            weight=round(weight, 2),
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.ML_MODEL,
            family="model",
            matches=(f"p(spam)={probability:.4f}",),
        )

    if has_fraud_category:
        weight = 10.0 + 20.0 * min(1.0, (probability - threshold) / (1.0 - threshold))
        return Evidence(
            code="model.text_bulk_with_fraud_cues",
            label="Reads as bulk messaging and carries fraud cues",
            detail=(
                f"The text classifier scored this {probability:.0%} on its spam "
                "scale. That measures whether a message looks like unsolicited "
                "bulk sending, not whether it is fraud - but combined with the "
                "scam-pattern cues found separately, the two corroborate."
            ),
            severity=Severity.MEDIUM,
            weight=round(weight, 2),
            kind=EvidenceKind.INFERENCE,
            source=EvidenceSource.ML_MODEL,
            family="model",
            matches=(f"p(spam)={probability:.4f}",),
        )

    return Evidence(
        code="model.text_bulk_only",
        label="Reads as bulk messaging, but no fraud cues were found",
        detail=(
            f"The text classifier scored this {probability:.0%} on its spam scale, "
            "which indicates unsolicited bulk sending. No fraud-specific pattern "
            "was detected, so this most likely reflects marketing rather than an "
            "attempt to defraud you."
        ),
        severity=Severity.LOW,
        weight=6.0,
        kind=EvidenceKind.INFERENCE,
        source=EvidenceSource.ML_MODEL,
        family="model",
        matches=(f"p(spam)={probability:.4f}",),
    )


def _apply_family_caps(evidence: list[Evidence]) -> tuple[dict[str, float], float]:
    """Sum weights per family, clamped to each family's cap."""
    totals: dict[str, float] = {}
    for item in evidence:
        totals[item.family] = totals.get(item.family, 0.0) + item.weight

    capped: dict[str, float] = {}
    for family, raw in totals.items():
        cap = FAMILY_CAPS.get(family)
        if cap is None:
            capped[family] = raw
        elif raw >= 0:
            capped[family] = min(raw, cap)
        else:
            capped[family] = max(raw, -cap)
    return capped, sum(capped.values())


def assess(
    evidence: list[Evidence],
    *,
    model_confidence: float | None = None,
    model_name: str | None = None,
    model_version: str | None = None,
    heuristic_only: bool = True,
    insufficient: bool = False,
    insufficient_reason: str | None = None,
    limitations: list[str] | None = None,
    scam_category: str | None = None,
    scam_category_label: str | None = None,
) -> RiskAssessment:
    """Combine evidence into a verdict.

    `insufficient=True` short-circuits to INSUFFICIENT_EVIDENCE: callers set it
    when the input could not be parsed or is too short to carry signal. The
    evidence collected so far is still returned so the user sees what we did
    look at.
    """
    limitations = list(limitations or [])

    if insufficient:
        return RiskAssessment(
            verdict=Verdict.INSUFFICIENT_EVIDENCE,
            risk_score=0,
            model_confidence=model_confidence,
            model_name=model_name,
            model_version=model_version,
            heuristic_only=heuristic_only,
            evidence=evidence,
            primary_reasons=[insufficient_reason or "Not enough information to assess this input."],
            limitations=limitations,
            scam_category=scam_category,
            scam_category_label=scam_category_label,
            score_breakdown={},
        )

    capped, total = _apply_family_caps(evidence)
    score = int(round(max(0.0, min(100.0, total))))

    # --- Band ---
    if score <= SAFE_MAX:
        verdict = Verdict.SAFE
    elif score <= SUSPICIOUS_MAX:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.DANGEROUS

    # --- Conflict detection ---
    # "Strong" means medium-or-higher severity on the risk side and a weight of
    # at least 10 on the benign side, so ordinary low-level noise on either side
    # does not trip the gate.
    strong_risk = [
        e for e in evidence if e.weight > 0 and _SEVERITY_RANK.get(e.severity, 0) >= 2
    ]
    strong_benign = [e for e in evidence if e.weight <= -10.0]
    conflicting = bool(strong_risk and strong_benign)

    # --- Corroboration gate ---
    # DANGEROUS requires risk evidence from at least two independent families
    # AND at least one directly observed fact. The second condition is what
    # stops a pile of interpretations escalating on its own: a verdict this
    # severe must rest on something the user can check for themselves.
    positive = [e for e in evidence if e.weight > 0]
    risk_families = {e.family for e in positive}
    has_observation = any(e.kind == EvidenceKind.OBSERVATION for e in positive)
    corroborated = len(risk_families) >= MIN_FAMILIES_FOR_DANGEROUS and has_observation

    if verdict == Verdict.DANGEROUS and not corroborated:
        verdict = Verdict.SUSPICIOUS
        limitations.append(
            "The risk evidence is not independent enough to escalate: SCAMX "
            "requires findings from at least two separate categories, including "
            "at least one directly observed fact, before reporting something as "
            "dangerous. This is reported as suspicious instead."
        )
    # The conflict gate moves the verdict toward SUSPICIOUS from EITHER
    # direction. When strong evidence exists on both sides the honest answer is
    # "we are not sure" - reporting SAFE because benign weights happened to
    # out-sum risk weights would bury a real warning just as badly as
    # over-escalating would raise a false one.
    if conflicting and verdict in (Verdict.DANGEROUS, Verdict.SAFE):
        previous = verdict
        verdict = Verdict.SUSPICIOUS
        limitations.append(
            "Strong evidence was found on both sides, so this is reported as "
            f"suspicious rather than {previous.lower()}. Treat it with caution and "
            "verify through an official channel you already trust."
        )

    # --- Primary reasons: the heaviest risk evidence that actually counted ---
    ordered = sorted(
        [e for e in evidence if e.weight > 0],
        key=lambda e: (-_SEVERITY_RANK.get(e.severity, 0), -e.weight),
    )
    primary = [e.label for e in ordered[:4]]
    if not primary:
        benign_ordered = sorted(evidence, key=lambda e: e.weight)
        primary = [e.label for e in benign_ordered[:3]] or [
            "No risk indicators were found in the supplied input."
        ]

    breakdown = {k: round(v, 2) for k, v in sorted(capped.items())}
    breakdown["_total"] = round(total, 2)
    breakdown["_score"] = float(score)

    return RiskAssessment(
        verdict=verdict,
        risk_score=score,
        model_confidence=model_confidence,
        model_name=model_name,
        model_version=model_version,
        heuristic_only=heuristic_only,
        evidence=evidence,
        primary_reasons=primary,
        limitations=limitations,
        conflicting_signals=conflicting,
        scam_category=scam_category,
        scam_category_label=scam_category_label,
        score_breakdown=breakdown,
    )
