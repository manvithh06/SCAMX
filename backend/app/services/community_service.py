"""Community reports: normalisation, fingerprinting and verified-report evidence.

The trust boundary, stated once
-------------------------------
A community report is a claim by an anonymous user. SCAMX treats it as
*nothing* until an operator holding `MODERATION_TOKEN` marks it VERIFIED. Only
then does it reach the risk engine, and even then:

* it is one evidence item in the ``community`` family, capped at
  ``FAMILY_CAPS["community"]`` (10 points) - enough to tip a borderline scan,
  never enough to make a clean one SUSPICIOUS on its own;
* it is labelled with its provenance (``source="community"``) so the report and
  the explainer can say exactly where it came from;
* PENDING, REJECTED and DUPLICATE reports are never read here.

Normalisation is shared with the reporting endpoint so the fingerprint a report
is stored under is exactly the one a later scan looks up.
"""
from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzers.extractors import hash_identifier, normalize_phone
from app.core.config import get_settings
from app.core.errors import ValidationError
from app.db.models import CommunityReport, ReportStatus
from app.db.models.enums import EvidenceKind, EvidenceSource, Severity
from app.services.risk_engine import FAMILY_CAPS, Evidence

REPORTABLE_KINDS = ("domain", "url", "email_address", "phone_number")

# One verified report contributes the full family cap; further matches add
# nothing (the family is capped) but are still listed so the user sees them.
VERIFIED_REPORT_WEIGHT = FAMILY_CAPS["community"]


def normalise_indicator(kind: str, value: str) -> str:
    """Canonical form of a reportable indicator.

    Raises `ValidationError` when a domain or URL does not parse.
    """
    cleaned = value.strip()
    if kind == "phone_number":
        return normalize_phone(cleaned)
    if kind in {"domain", "url"}:
        from app.analyzers.url_features import extract_features

        features = extract_features(cleaned)
        if not features.parse_ok:
            raise ValidationError(
                f"'{cleaned[:80]}' could not be parsed as a {kind.replace('_', ' ')}."
            )
        return features.registered_domain if kind == "domain" else cleaned.lower()
    return cleaned.lower()


def report_fingerprint(kind: str, normalised: str) -> str:
    return hash_identifier(f"{kind}:{normalised}", get_settings().fingerprint_salt)


def _candidate_fingerprints(
    *,
    urls: Iterable[str] = (),
    domains: Iterable[str] = (),
    phones: Iterable[str] = (),
    emails: Iterable[str] = (),
) -> dict[str, tuple[str, str]]:
    """fingerprint -> (kind, normalised value) for every scan indicator.

    A report against a *domain* should match a scan that only contained a URL
    or an email address on that domain, so registered domains are derived from
    both here rather than relying on each caller to pass them.
    """
    from app.analyzers.url_features import extract_features

    urls = [u for u in urls if u]
    emails = [e for e in emails if e]
    derived_domains = [extract_features(u).registered_domain for u in urls]
    derived_domains += [
        extract_features(e.rsplit("@", 1)[1]).registered_domain
        for e in emails
        if "@" in e
    ]

    out: dict[str, tuple[str, str]] = {}
    for kind, values in (
        ("url", urls),
        ("domain", [*domains, *derived_domains]),
        ("phone_number", phones),
        ("email_address", emails),
    ):
        for raw in values:
            if not raw:
                continue
            try:
                normalised = normalise_indicator(kind, raw)
            except ValidationError:
                continue
            if normalised:
                out[report_fingerprint(kind, normalised)] = (kind, normalised)
    return out


def verified_report_evidence(
    db: Session,
    *,
    urls: Iterable[str] = (),
    domains: Iterable[str] = (),
    phones: Iterable[str] = (),
    emails: Iterable[str] = (),
) -> list[Evidence]:
    """Evidence items for operator-VERIFIED reports matching a scan's indicators.

    Returns an empty list when nothing matches - the common case. Never reads a
    report in any status other than VERIFIED.
    """
    candidates = _candidate_fingerprints(
        urls=urls, domains=domains, phones=phones, emails=emails
    )
    if not candidates:
        return []

    reports = db.scalars(
        select(CommunityReport)
        .where(
            CommunityReport.indicator_fingerprint.in_(list(candidates)),
            CommunityReport.status == ReportStatus.VERIFIED,
        )
        .order_by(CommunityReport.created_at)
    ).all()

    evidence: list[Evidence] = []
    for index, report in enumerate(reports):
        kind, value = candidates[report.indicator_fingerprint]
        noun = kind.replace("_", " ")
        reported_as = (
            f" as {report.category.replace('_', ' ')}" if report.category else ""
        )
        evidence.append(
            Evidence(
                code="community.verified_report",
                label=f"This {noun} matches a verified community report",
                detail=(
                    f"The {noun} {value} was reported{reported_as} by "
                    f"{report.report_count} submission"
                    f"{'s' if report.report_count != 1 else ''}, and an operator "
                    "of this SCAMX deployment reviewed and verified the report. "
                    "This is local moderation, not an external threat feed; it "
                    f"contributes at most {VERIFIED_REPORT_WEIGHT:.0f} points."
                ),
                severity=Severity.MEDIUM,
                # Only the first match carries weight; the family cap would
                # discard the rest anyway, and zero makes that explicit.
                weight=VERIFIED_REPORT_WEIGHT if index == 0 else 0.0,
                kind=EvidenceKind.OBSERVATION,
                source=EvidenceSource.COMMUNITY,
                family="community",
                matches=(f"report:{report.id}",),
            )
        )
    return evidence
