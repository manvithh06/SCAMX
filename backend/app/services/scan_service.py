"""Scan orchestration: analyse, assess, explain, persist.

One function per scan type, each following the same five steps so the pipeline
is auditable and the scan types cannot drift apart:

    1. parse / analyse the input (passive only)
    2. build Evidence from the analyzers
    3. consult the trained models, if available
    4. assess with the risk engine
    5. explain, then persist the scan with its evidence and indicators

Persistence happens in one transaction per scan: a failure leaves no partial
scan and no orphaned graph nodes.

PRIVACY
=======
`STORE_RAW_CONTENT` defaults to false, in which case the submitted body is used
for analysis in memory and then discarded - only derived evidence, extracted
indicators, a 240-character preview and a salted fingerprint are written. The
preview is stored because a history list is useless without it; it is always
rendered as text by the frontend, never as markup.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.analyzers.email_parser import EmailAnalysis, parse_email
from app.analyzers.extractors import fingerprint, safe_preview
from app.analyzers.ocr import OcrResult, extract_text
from app.core.config import get_settings
from app.db.models import (
    EvidenceKind,
    EvidenceSource,
    Scan,
    ScanEvidence,
    ScanType,
    Severity,
    Verdict,
)
from app.services import indicator_service
from app.services.community_service import verified_report_evidence
from app.services.explainer import Explanation, explain
from app.services.ml_registry import TEXT_MODEL_KIND, get_registry
from app.services.risk_engine import (
    ENGINE_VERSION,
    Evidence,
    RiskAssessment,
    assess,
    model_evidence_for_text,
    model_evidence_for_url,
)
from app.services.text_scan import TextScanResult, scan_text_content
from app.services.url_analysis import analyze_url, build_url_evidence

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ScanOutcome:
    """Everything an API handler needs to build a response."""

    scan: Scan
    assessment: RiskAssessment
    explanation: Explanation
    # Scan-type-specific detail for the investigation report.
    detail: dict


# --------------------------------------------------------------------------
# Shared persistence
# --------------------------------------------------------------------------
def _persist(
    db: Session,
    *,
    scan_type: str,
    assessment: RiskAssessment,
    explanation: Explanation,
    raw_content: str,
    preview_source: str,
    detail: dict,
    duration_ms: int,
    is_demo: bool,
    urls: tuple[str, ...] = (),
    domains: tuple[str, ...] = (),
    phones: tuple[str, ...] = (),
    emails: tuple[str, ...] = (),
    upi_ids: tuple[str, ...] = (),
    brands: tuple[tuple[str, float], ...] = (),
) -> Scan:
    settings = get_settings()
    fp = fingerprint(raw_content, settings.fingerprint_salt)

    scan = Scan(
        scan_type=scan_type,
        input_fingerprint=fp,
        input_preview=safe_preview(preview_source, 240),
        raw_content=raw_content[:200_000] if settings.store_raw_content else None,
        verdict=assessment.verdict,
        risk_score=assessment.risk_score,
        model_confidence=assessment.model_confidence,
        heuristic_only=assessment.heuristic_only,
        model_name=assessment.model_name,
        model_version=assessment.model_version,
        engine_version=ENGINE_VERSION,
        scam_category=assessment.scam_category,
        explanation=explanation.model_dump(),
        analysis_detail=detail,
        duration_ms=duration_ms,
        is_demo=is_demo,
    )
    db.add(scan)
    db.flush()

    for item in assessment.evidence:
        db.add(
            ScanEvidence(
                scan_id=scan.id,
                code=item.code,
                label=item.label[:160],
                detail=item.detail,
                kind=item.kind,
                source=item.source,
                severity=item.severity,
                weight=item.weight,
            )
        )

    indicator_service.record_scan_indicators(
        db,
        scan,
        urls=urls,
        domains=domains,
        phones=phones,
        emails=emails,
        upi_ids=upi_ids,
        brands=brands,
        scam_category=assessment.scam_category,
        # Only text-bearing scans get a template fingerprint; a single URL is
        # not a message template and would create meaningless edges.
        fingerprint=fp if scan_type != ScanType.URL else None,
    )

    db.commit()
    db.refresh(scan)
    return scan


# --------------------------------------------------------------------------
# URL / website
# --------------------------------------------------------------------------
async def scan_url(
    db: Session, raw_url: str, *, is_demo: bool = False, website_mode: bool = False
) -> ScanOutcome:
    """Scan a single URL.

    `website_mode` adds the domain-level framing used by the Website DNA view.
    The analysis itself is identical and equally passive: the page is never
    fetched, in either mode.
    """
    started = time.perf_counter()
    features, dna = analyze_url(raw_url)
    scan_type = ScanType.WEBSITE if website_mode else ScanType.URL

    if not features.parse_ok:
        assessment = assess(
            [],
            insufficient=True,
            insufficient_reason=(
                "The submitted text could not be parsed as a URL. Check for typos "
                "or missing characters, and include the full address."
            ),
            heuristic_only=True,
        )
        explanation = await explain(
            assessment, scan_type=scan_type, subject_label="the submitted text"
        )
        scan = _persist(
            db,
            scan_type=scan_type,
            assessment=assessment,
            explanation=explanation,
            raw_content=raw_url,
            preview_source=raw_url,
            detail={"parse_ok": False, "submitted": safe_preview(raw_url, 200)},
            duration_ms=int((time.perf_counter() - started) * 1000),
            is_demo=is_demo,
        )
        return ScanOutcome(scan, assessment, explanation, scan.analysis_detail or {})

    evidence = build_url_evidence(features, dna)
    evidence.extend(
        verified_report_evidence(
            db,
            urls=(raw_url,),
            domains=(features.registered_domain,) if features.registered_domain else (),
        )
    )

    registry = get_registry()
    probability, loaded = registry.predict_url(features.to_vector())
    if probability is not None:
        evidence.append(
            model_evidence_for_url(
                probability,
                loaded.threshold,
                loaded.name,
                precision=loaded.metric("precision"),
                recall=loaded.metric("recall"),
            )
        )

    limitations: list[str] = []
    if probability is None:
        limitations.append(
            loaded.unavailable_reason
            or "The URL model was unavailable, so only transparent rules were applied."
        )
    if website_mode:
        limitations.append(
            "This is a passive analysis of the address and domain name only. "
            "SCAMX did not load the page, so it cannot describe the site's "
            "content, forms or certificates."
        )

    brands = tuple((m.brand, m.similarity) for m in dna.brand_matches[:3])
    category = "credential_phishing" if dna.impersonation_suspected else None

    assessment = assess(
        evidence,
        model_confidence=probability,
        model_name=loaded.name if probability is not None else None,
        model_version=loaded.version if probability is not None else None,
        heuristic_only=probability is None,
        limitations=limitations,
        scam_category=category,
        scam_category_label="Credential phishing" if category else None,
    )

    detail = {
        "url_features": features.to_dict(),
        "domain_dna": {
            "host": dna.host,
            "registered_domain": dna.registered_domain,
            "suffix": dna.suffix,
            "subdomain": dna.subdomain,
            "is_allowlisted": dna.is_allowlisted,
            "allowlisted_brand": dna.allowlisted_brand,
            "is_punycode": dna.is_punycode,
            "decoded_host": dna.decoded_host,
            "mixed_scripts": list(dna.mixed_scripts),
            "homoglyph_folded": dna.homoglyph_folded,
            "impersonation_suspected": dna.impersonation_suspected,
            "impersonated_brand": dna.impersonated_brand,
            "brand_matches": [
                {
                    "brand": m.brand,
                    "kind": m.kind,
                    "similarity": m.similarity,
                    "matched_on": m.matched_on,
                    "detail": m.detail,
                }
                for m in dna.brand_matches
            ],
            "notes": dna.notes,
        },
        "score_breakdown": assessment.score_breakdown,
        "passive_only": True,
    }

    explanation = await explain(
        assessment,
        scan_type=scan_type,
        subject_label=f"the link {features.host}",
        excerpt=raw_url,
    )
    scan = _persist(
        db,
        scan_type=scan_type,
        assessment=assessment,
        explanation=explanation,
        raw_content=raw_url,
        preview_source=raw_url,
        detail=detail,
        duration_ms=int((time.perf_counter() - started) * 1000),
        is_demo=is_demo,
        urls=(raw_url,),
        domains=(features.registered_domain,) if features.registered_domain else (),
        brands=brands,
    )
    return ScanOutcome(scan, assessment, explanation, detail)


# --------------------------------------------------------------------------
# Text-bearing scans (SMS / screenshot text)
# --------------------------------------------------------------------------
async def scan_sms(db: Session, text: str, *, is_demo: bool = False) -> ScanOutcome:
    """Scan a pasted SMS or chat message."""
    started = time.perf_counter()
    content = (text or "").strip()
    result = scan_text_content(content, scan_label="message")
    assessment, probability = _assess_text(
        result, content, _community_evidence(db, result)
    )

    extracted = result.extracted
    brands = _brands_from_urls(result)

    detail = {
        "text_analysis": {
            "char_count": result.analysis.char_count,
            "rule_score": result.analysis.rule_score,
            "categories": [
                {"code": c, "label": lab, "cue_matches": n}
                for c, lab, n in result.analysis.categories
            ],
            "top_category": result.analysis.top_category,
            "is_fraud_category": result.analysis.is_fraud_category,
            "notes": result.analysis.notes,
            "language": _language_detail(result),
        },
        "extracted_indicators": {
            "urls": list(extracted.urls),
            "domains": list(extracted.domains),
            "phones": list(extracted.phones),
            "emails": list(extracted.emails),
            "upi_ids": list(extracted.upi_ids),
            "amounts": list(extracted.amounts),
        },
        "link_analysis": {
            url: feat.to_dict() for url, feat in result.url_findings.items()
        },
        "model_probability_is_spam_not_fraud": probability,
        "score_breakdown": assessment.score_breakdown,
    }

    explanation = await explain(
        assessment,
        scan_type=ScanType.SMS,
        subject_label="this message",
        excerpt=content,
    )
    scan = _persist(
        db,
        scan_type=ScanType.SMS,
        assessment=assessment,
        explanation=explanation,
        raw_content=content,
        preview_source=content,
        detail=detail,
        duration_ms=int((time.perf_counter() - started) * 1000),
        is_demo=is_demo,
        urls=extracted.urls,
        domains=extracted.domains,
        phones=extracted.phones,
        emails=extracted.emails,
        upi_ids=extracted.upi_ids,
        brands=brands,
    )
    return ScanOutcome(scan, assessment, explanation, detail)


def _language_detail(result: TextScanResult) -> dict:
    """The detected language, for the stored scan detail."""
    language = result.analysis.language
    return {
        "code": language.code,
        "label": language.label,
        "present": list(language.present),
        "devanagari_share": language.devanagari_share,
        "kannada_share": language.kannada_share,
    }


def _brands_from_urls(result: TextScanResult) -> tuple[tuple[str, float], ...]:
    """Collect brand impersonation findings across every link in a message."""
    from app.analyzers.domain_dna import analyze_domain

    found: dict[str, float] = {}
    for feat in result.url_findings.values():
        dna = analyze_domain(
            feat.host, feat.registered_domain, feat.suffix, feat.subdomain, feat.decoded_host
        )
        for match in dna.brand_matches[:2]:
            found[match.brand] = max(found.get(match.brand, 0.0), match.similarity)
    return tuple(found.items())


def _community_evidence(
    db: Session,
    result: TextScanResult,
    *,
    extra_emails: tuple[str, ...] = (),
    exclude_urls: frozenset[str] = frozenset(),
) -> list[Evidence]:
    """Verified-report evidence for the indicators extracted from a text."""
    ex = result.extracted
    return verified_report_evidence(
        db,
        urls=[u for u in ex.urls if u not in exclude_urls],
        domains=ex.domains,
        phones=ex.phones,
        emails=tuple(ex.emails) + extra_emails,
    )


def _assess_text(
    result: TextScanResult, content: str, extra: list[Evidence] | None = None
) -> tuple[RiskAssessment, float | None]:
    """Run the text model over `content` and assess."""
    evidence = list(result.evidence) + list(extra or [])
    analysis = result.analysis

    registry = get_registry()
    language = analysis.language
    limitations = list(result.limitations)

    if language.native_script:
        # The classifier's vocabulary is English SMS. On Devanagari or Kannada
        # text almost every token is unseen, so its probability would describe
        # nothing about the message. It is not consulted rather than shown.
        probability, loaded = None, registry.get(TEXT_MODEL_KIND)
        limitations.append(
            f"This message is in {language.label}. The text model was trained on "
            "English SMS only, so it was not applied; the verdict comes from the "
            f"{language.label} and English rule patterns. Those cue sets are checked "
            "against a hand-written test set, not a measured real-world accuracy."
        )
    else:
        probability, loaded = registry.predict_text(content)
        if probability is not None:
            evidence.append(model_evidence_for_text(probability, analysis.is_fraud_category))
        else:
            limitations.append(
                loaded.unavailable_reason
                or "The text model was unavailable, so only transparent rules were applied."
            )
        limitations.append(
            "The text model was trained on English SMS labelled spam/not-spam, so it "
            "measures whether a message reads like bulk sending - not whether it is "
            "fraud. The fraud determination comes from the rule patterns."
        )
        if language.code == "hinglish":
            limitations.append(
                "This message is in romanised Hindi. The text model has seen little "
                "or none of it, so its score is weak evidence here; the romanised-Hindi "
                "rule patterns carry the determination."
            )

    return (
        assess(
            evidence,
            model_confidence=probability,
            model_name=loaded.name if probability is not None else None,
            model_version=loaded.version if probability is not None else None,
            heuristic_only=probability is None,
            insufficient=result.insufficient,
            insufficient_reason=result.insufficient_reason,
            limitations=limitations,
            scam_category=analysis.top_category if analysis.is_fraud_category else None,
            scam_category_label=(
                analysis.top_category_label if analysis.is_fraud_category else None
            ),
        ),
        probability,
    )


# --------------------------------------------------------------------------
# Email
# --------------------------------------------------------------------------
def build_email_evidence(email: EmailAnalysis) -> list[Evidence]:
    """Header-authenticity Evidence. Claims are labelled as claims."""
    out: list[Evidence] = []

    def add(code, label, detail, severity, weight, family, kind=EvidenceKind.OBSERVATION,
            source=EvidenceSource.PARSER, matches=()):  # noqa: ANN001
        out.append(
            Evidence(code=code, label=label, detail=detail, severity=severity,
                     weight=weight, kind=kind, source=source, family=family,
                     matches=tuple(matches))
        )

    if email.display_name_spoof:
        add(
            "email.display_name_spoof",
            "Sender name does not match the sending address",
            (
                f"The message displays as '{email.from_display_name}' but was sent "
                f"from '{email.from_address}'. Mail clients show the name, not the "
                f"address, which is why this works. The name implies "
                f"'{email.display_name_claimed_domain}'."
            ),
            Severity.HIGH,
            30.0,
            "email_sender_authenticity",
            matches=(email.from_display_name, email.from_address),
        )

    if email.reply_to_mismatch:
        add(
            "email.reply_to_mismatch",
            "Replies would go to a different domain",
            (
                f"The message claims to come from '{email.from_domain}' but replies "
                f"are directed to '{email.reply_to_domain}'. Legitimate senders "
                "receive replies on their own domain."
            ),
            Severity.HIGH,
            22.0,
            "email_sender_authenticity",
            matches=(email.from_domain, email.reply_to_domain),
        )

    if email.return_path_mismatch:
        add(
            "email.return_path_mismatch",
            "Bounce address is on a different domain",
            (
                f"The envelope return path is '{email.return_path_domain}', which "
                f"differs from the visible sender domain '{email.from_domain}'. This "
                "is common in bulk mail, including legitimate mailing lists, so it "
                "is weak evidence on its own."
            ),
            Severity.LOW,
            8.0,
            "email_sender_authenticity",
            matches=(email.return_path_domain,),
        )

    auth = email.auth_results
    failed = [m for m, r in auth.items() if r in {"fail", "softfail", "permerror"}]
    if failed:
        add(
            "email.authentication_failed",
            f"Sender authentication failed ({', '.join(sorted(failed)).upper()})",
            (
                "The receiving mail server recorded "
                + ", ".join(f"{m.upper()}={auth[m]}" for m in sorted(failed))
                + ". That indicates the message was not authorised by the domain it "
                "claims to come from. Note this is the header's own claim - SCAMX "
                "does not perform DNS lookups to re-verify it."
            ),
            Severity.HIGH,
            26.0,
            "email_sender_authenticity",
            kind=EvidenceKind.OBSERVATION,
            matches=tuple(f"{m}={auth[m]}" for m in sorted(failed)),
        )
    elif auth:
        passed = [m for m, r in auth.items() if r == "pass"]
        if passed:
            add(
                "email.authentication_passed",
                f"Sender authentication passed ({', '.join(sorted(passed)).upper()})",
                (
                    "The receiving server recorded "
                    + ", ".join(f"{m.upper()}=pass" for m in sorted(passed))
                    + ". The sending domain is authorised. This proves the domain is "
                    "genuine - it does not prove the domain is trustworthy, since "
                    "attackers authenticate their own lookalike domains correctly."
                ),
                Severity.INFO,
                -12.0,
                "benign_email",
                matches=tuple(f"{m}=pass" for m in sorted(passed)),
            )

    for shown, actual in email.link_text_mismatches[:4]:
        add(
            "email.link_text_mismatch",
            "A link displays one address but points at another",
            (
                f"The message shows the link text '{shown}' but the underlying "
                f"address is '{actual}'. This is the defining technique of email "
                "phishing."
            ),
            Severity.HIGH,
            28.0,
            "email_link_deception",
            matches=(shown, actual),
        )

    if email.risky_attachments:
        add(
            "email.risky_attachment",
            f"Attachment type commonly used to deliver malware ({len(email.risky_attachments)})",
            (
                "The message carries "
                + ", ".join(repr(a) for a in email.risky_attachments[:4])
                + ". File types like these can run code when opened. SCAMX reports "
                "the declared filename only; it does not open or scan attachments."
            ),
            Severity.HIGH,
            24.0,
            "email_attachment",
            matches=email.risky_attachments[:4],
        )

    return out


async def scan_email(
    db: Session, raw: str | bytes, *, is_demo: bool = False
) -> ScanOutcome:
    """Scan a pasted email or an uploaded .eml file."""
    started = time.perf_counter()
    email = parse_email(raw)
    raw_text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw

    if not email.parsed:
        assessment = assess(
            [],
            insufficient=True,
            insufficient_reason=email.parse_error or "The email could not be parsed.",
        )
        explanation = await explain(
            assessment, scan_type=ScanType.EMAIL, subject_label="the submitted email"
        )
        scan = _persist(
            db,
            scan_type=ScanType.EMAIL,
            assessment=assessment,
            explanation=explanation,
            raw_content=raw_text,
            preview_source=raw_text,
            detail={"parsed": False, "parse_error": email.parse_error},
            duration_ms=int((time.perf_counter() - started) * 1000),
            is_demo=is_demo,
        )
        return ScanOutcome(scan, assessment, explanation, scan.analysis_detail or {})

    # Body text goes through the same text pipeline as SMS, with the subject
    # prepended because subject lines carry much of the social engineering.
    body_for_analysis = f"{email.subject}\n\n{email.text_body}".strip()
    result = scan_text_content(body_for_analysis, scan_label="email")
    header_evidence = build_email_evidence(email)
    header_evidence.extend(
        verified_report_evidence(
            db,
            urls=[
                u
                for u in dict.fromkeys(list(result.extracted.urls) + list(email.body_urls))
                if u not in {shown for shown, _ in email.link_text_mismatches}
            ],
            phones=result.extracted.phones,
            emails=tuple(e for e in (email.from_address, email.reply_to) if e)
            + tuple(result.extracted.emails),
        )
    )
    assessment, probability = _assess_text(result, body_for_analysis, header_evidence)

    if not email.from_address:
        assessment.limitations.append(
            "No sender headers were present, so sender authenticity could not be "
            "checked. Only the message wording and links were analysed."
        )
    if not email.has_auth_results_header:
        assessment.limitations.append(
            "The message carried no Authentication-Results header, so SPF, DKIM "
            "and DMARC status is unknown."
        )

    # Exclude anchor display text from the indicator set as well as from the
    # risk analysis. It reaches `result.extracted.urls` because an HTML-only
    # email's text body is the tag-stripped markup, which still contains the
    # visible link text. Recording it as a URL the email "contained" would add a
    # graph edge from a phishing scan to the real bank's domain - a relationship
    # the evidence does not support.
    decoy_urls = {shown for shown, _ in email.link_text_mismatches}
    all_urls = tuple(
        u
        for u in dict.fromkeys(list(result.extracted.urls) + list(email.body_urls))
        if u not in decoy_urls
    )
    from app.analyzers.url_features import extract_features

    all_domains = tuple(
        dict.fromkeys(
            d
            for d in (extract_features(u).registered_domain for u in all_urls)
            if d
        )
    )
    sender_emails = tuple(
        e for e in (email.from_address, email.reply_to) if e
    ) + result.extracted.emails

    detail = {
        "email_headers": {
            "subject": email.subject,
            "from_address": email.from_address,
            "from_display_name": email.from_display_name,
            "from_domain": email.from_domain,
            "reply_to": email.reply_to,
            "reply_to_domain": email.reply_to_domain,
            "return_path": email.return_path,
            "date": email.date,
            "message_id": email.message_id,
            "received_count": email.received_count,
            "to_count": len(email.to_addresses),
        },
        "authenticity": {
            "reply_to_mismatch": email.reply_to_mismatch,
            "return_path_mismatch": email.return_path_mismatch,
            "display_name_spoof": email.display_name_spoof,
            "display_name_claimed_domain": email.display_name_claimed_domain,
            "auth_results_claimed": email.auth_results,
            "has_auth_results_header": email.has_auth_results_header,
            "link_text_mismatches": [
                {"displayed": s, "actual": a} for s, a in email.link_text_mismatches
            ],
        },
        "attachments": [dict(a) for a in email.attachments],
        "risky_attachments": list(email.risky_attachments),
        "text_analysis": {
            "char_count": result.analysis.char_count,
            "rule_score": result.analysis.rule_score,
            "categories": [
                {"code": c, "label": lab, "cue_matches": n}
                for c, lab, n in result.analysis.categories
            ],
            "top_category": result.analysis.top_category,
            "is_fraud_category": result.analysis.is_fraud_category,
            "language": _language_detail(result),
        },
        "extracted_indicators": {
            "urls": list(all_urls),
            "domains": list(all_domains),
            "phones": list(result.extracted.phones),
            "emails": list(dict.fromkeys(sender_emails)),
            "upi_ids": list(result.extracted.upi_ids),
        },
        "link_analysis": {u: f.to_dict() for u, f in result.url_findings.items()},
        "model_probability_is_spam_not_fraud": probability,
        "score_breakdown": assessment.score_breakdown,
        "notes": email.notes,
    }

    subject_label = (
        f"this email from {email.from_domain}" if email.from_domain else "this email"
    )
    explanation = await explain(
        assessment,
        scan_type=ScanType.EMAIL,
        subject_label=subject_label,
        excerpt=body_for_analysis,
    )
    scan = _persist(
        db,
        scan_type=ScanType.EMAIL,
        assessment=assessment,
        explanation=explanation,
        raw_content=raw_text,
        preview_source=f"{email.subject} - {email.text_body}".strip(" -"),
        detail=detail,
        duration_ms=int((time.perf_counter() - started) * 1000),
        is_demo=is_demo,
        urls=all_urls,
        domains=all_domains,
        phones=result.extracted.phones,
        emails=tuple(dict.fromkeys(sender_emails)),
        upi_ids=result.extracted.upi_ids,
        brands=_brands_from_urls(result),
    )
    return ScanOutcome(scan, assessment, explanation, detail)


# --------------------------------------------------------------------------
# Screenshot
# --------------------------------------------------------------------------
async def scan_screenshot(
    db: Session,
    image_bytes: bytes,
    content_type: str | None,
    *,
    confirmed_text: str | None = None,
    is_demo: bool = False,
) -> tuple[ScanOutcome | None, OcrResult]:
    """OCR a screenshot and classify the text.

    Returns `(outcome, ocr)`. `outcome` is None when OCR produced no text to
    classify - the caller returns the OCR result so the user can correct it and
    resubmit, rather than receiving a verdict based on nothing.

    When `confirmed_text` is supplied (the user reviewed and edited the
    extracted text), that text is classified instead of the OCR output.
    """
    started = time.perf_counter()
    # OCR is CPU-bound and synchronous. Run it off the event loop so the
    # server keeps answering (health checks included) while an image is read.
    ocr = await asyncio.to_thread(extract_text, image_bytes, content_type)

    text = (confirmed_text or ocr.text or "").strip()
    if not text:
        return None, ocr

    result = scan_text_content(text, scan_label="screenshot")

    ocr_evidence: list[Evidence] = []
    if confirmed_text is None and ocr.mean_confidence is not None and ocr.mean_confidence < 60:
        ocr_evidence.append(
            Evidence(
                code="ocr.low_confidence",
                label="Text recognition confidence was low",
                detail=(
                    f"Average character recognition confidence was "
                    f"{ocr.mean_confidence:.0f}%. Some words may be wrong, which can "
                    "affect the result. Review the extracted text and resubmit it "
                    "corrected if needed."
                ),
                severity=Severity.INFO,
                weight=0.0,
                kind=EvidenceKind.OBSERVATION,
                source=EvidenceSource.OCR,
                family="context",
                matches=(f"mean_confidence={ocr.mean_confidence}",),
            )
        )

    ocr_evidence.extend(_community_evidence(db, result))
    assessment, probability = _assess_text(result, text, ocr_evidence)
    if confirmed_text is None:
        assessment.limitations.append(
            "The text was read from an image by OCR and has not been confirmed by "
            "you. Check it for recognition errors - a misread link in particular "
            "changes the analysis."
        )

    detail = {
        "ocr": {
            "available": ocr.available,
            "success": ocr.success,
            "image_format": ocr.image_format,
            "width": ocr.width,
            "height": ocr.height,
            "word_count": ocr.word_count,
            "mean_confidence": ocr.mean_confidence,
            "notes": ocr.notes,
            "text_was_user_confirmed": confirmed_text is not None,
        },
        "extracted_text": text,
        "text_analysis": {
            "char_count": result.analysis.char_count,
            "rule_score": result.analysis.rule_score,
            "categories": [
                {"code": c, "label": lab, "cue_matches": n}
                for c, lab, n in result.analysis.categories
            ],
            "top_category": result.analysis.top_category,
            "is_fraud_category": result.analysis.is_fraud_category,
            "language": _language_detail(result),
        },
        "extracted_indicators": {
            "urls": list(result.extracted.urls),
            "domains": list(result.extracted.domains),
            "phones": list(result.extracted.phones),
            "emails": list(result.extracted.emails),
            "upi_ids": list(result.extracted.upi_ids),
            "amounts": list(result.extracted.amounts),
        },
        "link_analysis": {u: f.to_dict() for u, f in result.url_findings.items()},
        "model_probability_is_spam_not_fraud": probability,
        "score_breakdown": assessment.score_breakdown,
        # The image itself is never stored unless STORE_SCREENSHOTS is enabled,
        # which this build does not implement a storage path for.
        "image_retained": False,
    }

    explanation = await explain(
        assessment,
        scan_type=ScanType.SCREENSHOT,
        subject_label="the message in this screenshot",
        excerpt=text,
    )
    scan = _persist(
        db,
        scan_type=ScanType.SCREENSHOT,
        assessment=assessment,
        explanation=explanation,
        raw_content=text,
        preview_source=text,
        detail=detail,
        duration_ms=int((time.perf_counter() - started) * 1000),
        is_demo=is_demo,
        urls=result.extracted.urls,
        domains=result.extracted.domains,
        phones=result.extracted.phones,
        emails=result.extracted.emails,
        upi_ids=result.extracted.upi_ids,
        brands=_brands_from_urls(result),
    )
    return ScanOutcome(scan, assessment, explanation, detail), ocr
