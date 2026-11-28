"""Turn message text into weighted Evidence.

Combines three independent views of a message:

1. **Rule signals** from `app.analyzers.text_analysis` - transparent, explainable.
2. **Category cues** from the Indian-focused scam taxonomy.
3. **Embedded link analysis** - every URL in the message is scanned with the
   same URL pipeline the standalone URL scanner uses, so a clean message with a
   phishing link still escalates.

The ML text model is added by the caller (`scan_service`) because its weighting
depends on whether fraud cues were found - see `model_evidence_for_text`.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.analyzers.extractors import ExtractedText, extract_all
from app.analyzers.language import LANGUAGE_LABELS, normalize_indic_digits
from app.analyzers.text_analysis import TextAnalysis, analyze_text
from app.analyzers.url_features import UrlFeatures
from app.db.models.enums import EvidenceKind, EvidenceSource, Severity
from app.services.risk_engine import Evidence
from app.services.url_analysis import analyze_url, build_url_evidence

# Rule weights are defined on the rules themselves; map severity to the capped
# family so the risk engine can bound each group.
_FAMILY_FOR_CODE: dict[str, str] = {
    "text.credential_request": "text_credential",
    "text.identity_document_request": "text_credential",
    "text.remote_access_request": "text_credential",
    # Fear and urgency: correlated, so they share one capped family.
    "text.urgency_pressure": "text_pressure",
    "text.threat_consequence": "text_pressure",
    "text.generic_greeting": "text_pressure",
    "text.click_link_instruction": "text_pressure",
    "text.shouting_formatting": "text_pressure",
    # Money being requested: an independent fact about the message.
    "text.payment_demand": "text_payment",
    "text.unsolicited_reward": "text_payment",
    # Cutting the victim off from a second opinion: independent again, and the
    # single most conclusive lever when it appears.
    "text.secrecy_instruction": "text_isolation",
    "text.opt_out_present": "benign_text",
    "text.otp_do_not_share_notice": "benign_text",
    "text.transactional_receipt": "benign_text",
    "text.no_action_requested": "benign_text",
}


@dataclass(slots=True)
class TextScanResult:
    analysis: TextAnalysis
    extracted: ExtractedText
    evidence: list[Evidence] = field(default_factory=list)
    # Per-URL findings, keyed by the URL as it appeared in the message.
    url_findings: dict[str, UrlFeatures] = field(default_factory=dict)
    # The riskiest embedded URL, if any, for the report headline.
    worst_url: str | None = None
    insufficient: bool = False
    insufficient_reason: str | None = None
    limitations: list[str] = field(default_factory=list)


def scan_text_content(text: str, *, scan_label: str = "message") -> TextScanResult:
    """Analyse a message body and everything linked from it."""
    content = (text or "").strip()
    analysis = analyze_text(content)
    # Phone numbers and amounts written in Devanagari or Kannada digits are
    # extracted (and fingerprinted) in their ASCII form.
    extracted = extract_all(normalize_indic_digits(content))
    result = TextScanResult(analysis=analysis, extracted=extracted)

    if not content:
        result.insufficient = True
        result.insufficient_reason = f"No {scan_label} text was supplied."
        return result

    evidence: list[Evidence] = []

    # --- 1. Rule signals ---
    for sig in analysis.signals:
        family = _FAMILY_FOR_CODE.get(sig.code)
        if family is None:
            # Category signals arrive as `category.<code>`.
            family = "scam_category" if sig.code.startswith("category.") else "other"
        evidence.append(
            Evidence(
                code=sig.code,
                label=sig.label,
                detail=sig.detail,
                severity=sig.severity,
                weight=sig.weight,
                kind=sig.kind,
                source=EvidenceSource.HEURISTIC,
                family=family,
                matches=sig.matches,
            )
        )

    # --- Language ---
    language = analysis.language
    if language.code != "en":
        mixed = [LANGUAGE_LABELS.get(code, code) for code in language.present[1:]]
        evidence.append(
            Evidence(
                code="text.language_detected",
                label=f"Written in {language.label}",
                detail=(
                    f"The {scan_label} is primarily in {language.label}"
                    + (f", mixed with {' and '.join(mixed)}" if mixed else "")
                    + f". It was checked against the {language.label} cue sets as "
                    "well as the English ones. Language on its own carries no "
                    "weight: it only decides which patterns can apply."
                ),
                severity=Severity.INFO,
                weight=0.0,
                kind=EvidenceKind.OBSERVATION,
                source=EvidenceSource.PARSER,
                family="context",
            )
        )

    # --- 2. Embedded links ---
    worst_score = -1.0
    for url in extracted.urls[:10]:
        features, dna = analyze_url(url)
        if not features.parse_ok:
            continue
        result.url_findings[url] = features
        url_evidence = build_url_evidence(features, dna)
        # Re-label so the report makes clear the finding is about a link inside
        # the message, not about the message text.
        positive = sum(e.weight for e in url_evidence if e.weight > 0)
        if positive > worst_score:
            worst_score = positive
            result.worst_url = url
        for item in url_evidence:
            weight, family = item.weight, item.family
            detail = f"The {scan_label} links to '{url[:120]}'. {item.detail}"

            # A link to a legitimate domain does NOT make the surrounding
            # message safe. Scam messages routinely include one real link - to
            # the bank's genuine homepage, say - precisely to look credible.
            # Carrying the standalone-scan allowlist credit (-50) into a message
            # scan would let an attacker cancel out real risk evidence by
            # mentioning a trusted domain. The finding is kept for the report,
            # with its weight neutralised and its meaning stated plainly.
            if family == "benign_allowlist":
                weight, family = 0.0, "context"
                detail = (
                    f"The {scan_label} links to '{url[:120]}', which is a "
                    f"legitimate domain. Noted for completeness: a genuine link "
                    f"inside a message is not evidence that the message itself "
                    f"is trustworthy, since scam messages often include one to "
                    f"appear credible."
                )

            evidence.append(
                Evidence(
                    code=f"link.{item.code}",
                    label=f"Link in {scan_label}: {item.label}",
                    detail=detail,
                    severity=item.severity,
                    weight=weight,
                    kind=item.kind,
                    source=item.source,
                    family=family,
                    matches=item.matches,
                )
            )

    if not extracted.urls:
        result.limitations.append(
            f"The {scan_label} contains no links, so no destination could be "
            "analysed. Scams delivered entirely by phone call or reply are not "
            "detectable from text alone."
        )

    # --- 3. Payment handles ---
    if extracted.upi_ids:
        evidence.append(
            Evidence(
                code="text.upi_handle_present",
                label="Contains a UPI payment address",
                detail=(
                    f"The {scan_label} includes the UPI handle "
                    f"'{extracted.upi_ids[0]}'. An unsolicited message supplying a "
                    "payment address is asking you to send money to a stranger. "
                    "Receiving money never requires you to approve a request or "
                    "enter your PIN."
                ),
                severity=Severity.MEDIUM,
                weight=14.0,
                kind=EvidenceKind.OBSERVATION,
                source=EvidenceSource.PARSER,
                family="text_payment",
                matches=extracted.upi_ids[:3],
            )
        )

    # --- Insufficiency ---
    # Short text with no links and no signals genuinely cannot be judged.
    strong = [e for e in evidence if abs(e.weight) >= 10.0]
    if analysis.char_count < 25 and not extracted.urls and not strong:
        result.insufficient = True
        result.insufficient_reason = (
            f"The {scan_label} is too short and contains no links, so there is "
            "not enough to assess."
        )

    for note in analysis.notes:
        result.limitations.append(note)

    result.evidence = evidence
    return result
