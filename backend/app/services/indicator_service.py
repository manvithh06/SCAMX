"""Persisting extracted indicators and the evidence-typed edges between them.

Graph integrity rules enforced here:

* Every edge carries a `relationship_type` naming *how* it was established and
  an `evidence_note` explaining it in words.
* We never create an edge asserting shared ownership or a shared operator.
  `shares_fingerprint` means "these two messages normalise to the same template",
  which is a measured string fact - not a claim about who sent them.
* `worst_verdict` on an indicator is a styling hint derived from scans that
  referenced it. It is explicitly not a reputation score and never drives a
  verdict on its own.
"""
from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    ExtractedIndicator,
    IndicatorKind,
    IndicatorRelationship,
    RelationshipType,
    Scan,
    ScanIndicator,
    Verdict,
)
from app.db.base import utcnow

logger = logging.getLogger(__name__)

# Ordering used to decide whether a new verdict is "worse" than the stored one.
_VERDICT_RANK: dict[str, int] = {
    Verdict.INSUFFICIENT_EVIDENCE: 0,
    Verdict.SAFE: 1,
    Verdict.SUSPICIOUS: 2,
    Verdict.DANGEROUS: 3,
}


def upsert_indicator(
    db: Session,
    kind: str,
    value: str,
    display_value: str | None = None,
    verdict: str | None = None,
) -> ExtractedIndicator | None:
    """Create or update one indicator, returning it.

    Values are length-capped and normalised by the caller. Returns None for
    empty values so call sites can pass extractor output directly.
    """
    normalized = (value or "").strip().lower()[:512]
    if not normalized:
        return None

    existing = db.scalar(
        select(ExtractedIndicator).where(
            ExtractedIndicator.kind == kind,
            ExtractedIndicator.value == normalized,
        )
    )
    if existing is None:
        existing = ExtractedIndicator(
            kind=kind,
            value=normalized,
            display_value=(display_value or value)[:512],
            occurrence_count=1,
            worst_verdict=verdict,
        )
        db.add(existing)
        db.flush()
        return existing

    existing.occurrence_count += 1
    existing.last_seen = utcnow()
    if verdict and _VERDICT_RANK.get(verdict, 0) > _VERDICT_RANK.get(
        existing.worst_verdict or Verdict.INSUFFICIENT_EVIDENCE, 0
    ):
        existing.worst_verdict = verdict
    db.flush()
    return existing


def link_scan_to_indicator(
    db: Session,
    scan: Scan,
    indicator: ExtractedIndicator,
    relationship_type: str,
    evidence_note: str,
) -> None:
    """Attach an indicator to a scan with an explicit evidence type."""
    duplicate = db.scalar(
        select(ScanIndicator).where(
            ScanIndicator.scan_id == scan.id,
            ScanIndicator.indicator_id == indicator.id,
            ScanIndicator.relationship_type == relationship_type,
        )
    )
    if duplicate is not None:
        return
    db.add(
        ScanIndicator(
            scan_id=scan.id,
            indicator_id=indicator.id,
            relationship_type=relationship_type,
            evidence_note=evidence_note[:300],
        )
    )


def link_indicators(
    db: Session,
    source: ExtractedIndicator,
    target: ExtractedIndicator,
    relationship_type: str,
    evidence_note: str,
    confidence: float | None = None,
    origin_scan_id: uuid.UUID | None = None,
) -> None:
    """Create an indicator-to-indicator edge, if it does not already exist."""
    if source.id == target.id:
        return
    duplicate = db.scalar(
        select(IndicatorRelationship).where(
            IndicatorRelationship.source_id == source.id,
            IndicatorRelationship.target_id == target.id,
            IndicatorRelationship.relationship_type == relationship_type,
        )
    )
    if duplicate is not None:
        return
    db.add(
        IndicatorRelationship(
            source_id=source.id,
            target_id=target.id,
            relationship_type=relationship_type,
            evidence_note=evidence_note[:300],
            confidence=confidence,
            origin_scan_id=origin_scan_id,
        )
    )


def record_scan_indicators(
    db: Session,
    scan: Scan,
    *,
    urls: Iterable[str] = (),
    domains: Iterable[str] = (),
    phones: Iterable[str] = (),
    emails: Iterable[str] = (),
    upi_ids: Iterable[str] = (),
    brands: Iterable[tuple[str, float]] = (),
    scam_category: str | None = None,
    fingerprint: str | None = None,
) -> None:
    """Persist every indicator a scan produced, plus the edges between them.

    Called inside the scan transaction so a failure rolls the whole scan back
    rather than leaving a half-built graph.
    """
    verdict = scan.verdict
    domain_nodes: dict[str, ExtractedIndicator] = {}

    for domain in dict.fromkeys(d for d in domains if d):
        node = upsert_indicator(db, IndicatorKind.DOMAIN, domain, verdict=verdict)
        if node is None:
            continue
        domain_nodes[domain] = node
        link_scan_to_indicator(
            db,
            scan,
            node,
            RelationshipType.REFERENCES_DOMAIN,
            f"This scan analysed content referencing the domain '{domain}'.",
        )

    for url in dict.fromkeys(u for u in urls if u):
        node = upsert_indicator(db, IndicatorKind.URL, url, verdict=verdict)
        if node is None:
            continue
        link_scan_to_indicator(
            db,
            scan,
            node,
            RelationshipType.CONTAINS_URL,
            f"The scanned content contained the link '{url[:120]}'.",
        )
        # url -> domain edge, so the graph can collapse many URLs onto one host.
        from app.analyzers.url_features import extract_features

        reg = extract_features(url).registered_domain
        if reg and reg in domain_nodes:
            link_indicators(
                db,
                node,
                domain_nodes[reg],
                RelationshipType.REFERENCES_DOMAIN,
                f"The URL's registered domain is '{reg}'.",
                origin_scan_id=scan.id,
            )

    for phone in dict.fromkeys(p for p in phones if p):
        node = upsert_indicator(db, IndicatorKind.PHONE_NUMBER, phone, verdict=verdict)
        if node is not None:
            link_scan_to_indicator(
                db,
                scan,
                node,
                RelationshipType.MENTIONS_PHONE,
                f"The scanned content asked the recipient to contact '{phone}'.",
            )

    for email in dict.fromkeys(e for e in emails if e):
        node = upsert_indicator(db, IndicatorKind.EMAIL_ADDRESS, email, verdict=verdict)
        if node is not None:
            link_scan_to_indicator(
                db,
                scan,
                node,
                RelationshipType.MENTIONS_EMAIL,
                f"The scanned content referenced the address '{email}'.",
            )

    for upi in dict.fromkeys(u for u in upi_ids if u):
        node = upsert_indicator(db, IndicatorKind.EMAIL_ADDRESS, upi, verdict=verdict)
        if node is not None:
            link_scan_to_indicator(
                db,
                scan,
                node,
                RelationshipType.MENTIONS_EMAIL,
                f"The scanned content supplied the UPI payment handle '{upi}'.",
            )

    # --- Brand impersonation edges ---
    for brand_name, similarity in brands:
        brand_node = upsert_indicator(db, IndicatorKind.BRAND, brand_name)
        if brand_node is None:
            continue
        link_scan_to_indicator(
            db,
            scan,
            brand_node,
            RelationshipType.RESEMBLES_BRAND,
            f"The scanned content appears to impersonate {brand_name}.",
        )
        for domain, node in domain_nodes.items():
            link_indicators(
                db,
                node,
                brand_node,
                RelationshipType.RESEMBLES_BRAND,
                (
                    f"'{domain}' resembles or borrows the {brand_name} name, but is "
                    f"not an official {brand_name} domain. This is a string "
                    "similarity finding, not a statement about who operates it."
                ),
                confidence=similarity,
                origin_scan_id=scan.id,
            )

    # --- Category edge ---
    if scam_category:
        cat_node = upsert_indicator(db, IndicatorKind.SCAM_CATEGORY, scam_category)
        if cat_node is not None:
            link_scan_to_indicator(
                db,
                scan,
                cat_node,
                RelationshipType.CLASSIFIED_AS,
                f"Cues in the scanned content match the '{scam_category}' pattern.",
            )

    # --- Fingerprint edge: links campaign reuse of one message template ---
    if fingerprint:
        fp_node = upsert_indicator(
            db, IndicatorKind.FINGERPRINT, fingerprint, display_value=fingerprint[:16]
        )
        if fp_node is not None:
            link_scan_to_indicator(
                db,
                scan,
                fp_node,
                RelationshipType.SHARES_FINGERPRINT,
                (
                    "Template fingerprint of the scanned text. Messages sharing "
                    "this value are variants of one template; this says nothing "
                    "about who sent them."
                ),
            )
