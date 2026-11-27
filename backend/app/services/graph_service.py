"""Build the intelligence graph from persisted evidence.

Every node and every edge in the returned graph corresponds to a database row.
Nothing is synthesised at read time, and no edge is inferred from similarity
between nodes that was not already measured and stored by a scan.

The graph deliberately does NOT contain an "operated by the same actor" edge.
Shared infrastructure and shared templates are facts we can measure; common
ownership is an attribution claim we cannot support from this data.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    ExtractedIndicator,
    IndicatorRelationship,
    Scan,
    ScanIndicator,
)
from app.schemas.intelligence import GraphEdge, GraphNode, GraphResponse

RELATIONSHIP_LEGEND: dict[str, str] = {
    "contains_url": "The scanned content contained this link.",
    "references_domain": "The content or link resolves to this registered domain.",
    "mentions_phone": "The content asked the recipient to call this number.",
    "mentions_email": "The content referenced this address or payment handle.",
    "resembles_brand": (
        "The domain borrows or closely resembles this brand's name, and is not "
        "one of its official domains. A string-similarity finding, not a claim "
        "about who operates it."
    ),
    "shares_fingerprint": (
        "The message normalises to this template fingerprint. Messages sharing a "
        "fingerprint are variants of one template; this says nothing about who "
        "sent them."
    ),
    "reported_in": "A community report named this indicator.",
    "classified_as": "Cues in the content matched this scam pattern.",
}

_VERDICT_HINT = {
    "DANGEROUS": "dangerous",
    "SUSPICIOUS": "suspicious",
    "SAFE": "safe",
    "INSUFFICIENT_EVIDENCE": "unknown",
}


def build_graph(
    db: Session,
    *,
    node_limit: int = 300,
    include_demo: bool = True,
    kinds: list[str] | None = None,
    search: str | None = None,
    scan_id: str | None = None,
    min_occurrences: int = 1,
) -> GraphResponse:
    """Assemble nodes and edges, bounded by `node_limit`.

    `scan_id` restricts the graph to one investigation and its immediate
    neighbourhood, which is what the investigation page uses.
    """
    # --- Select the scans in scope ---
    scan_query = select(Scan)
    if not include_demo:
        scan_query = scan_query.where(Scan.is_demo.is_(False))
    if scan_id:
        scan_query = scan_query.where(Scan.id == scan_id)
    # Newest first so a truncated graph shows current activity.
    scan_query = scan_query.order_by(Scan.created_at.desc()).limit(node_limit)
    scans = list(db.scalars(scan_query))
    scan_ids = [s.id for s in scans]

    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    truncated = False

    for scan in scans:
        nid = f"scan:{scan.id}"
        nodes[nid] = GraphNode(
            id=nid,
            type="scan",
            label=f"{scan.scan_type.upper()} - {scan.verdict}",
            risk_hint=_VERDICT_HINT.get(scan.verdict),
            scan_id=scan.id,
            detail={
                "scan_type": scan.scan_type,
                "verdict": scan.verdict,
                "risk_score": scan.risk_score,
                "created_at": scan.created_at.isoformat(),
                "preview": scan.input_preview,
                "is_demo": scan.is_demo,
                "scam_category": scan.scam_category,
            },
        )

    if not scan_ids:
        return GraphResponse(
            nodes=[],
            edges=[],
            truncated=False,
            node_limit=node_limit,
            includes_demo_data=False,
            relationship_legend=RELATIONSHIP_LEGEND,
        )

    # --- Scan -> indicator edges ---
    link_query = (
        select(ScanIndicator, ExtractedIndicator)
        .join(ExtractedIndicator, ScanIndicator.indicator_id == ExtractedIndicator.id)
        .where(ScanIndicator.scan_id.in_(scan_ids))
    )
    if kinds:
        link_query = link_query.where(ExtractedIndicator.kind.in_(kinds))
    if min_occurrences > 1:
        link_query = link_query.where(
            ExtractedIndicator.occurrence_count >= min_occurrences
        )
    if search:
        link_query = link_query.where(
            ExtractedIndicator.value.ilike(f"%{search.lower()}%")
        )

    for link, indicator in db.execute(link_query).all():
        nid = f"{indicator.kind}:{indicator.value}"
        if nid not in nodes:
            if len(nodes) >= node_limit:
                truncated = True
                continue
            nodes[nid] = GraphNode(
                id=nid,
                type=indicator.kind,  # type: ignore[arg-type]
                label=(indicator.display_value or indicator.value)[:80],
                risk_hint=_VERDICT_HINT.get(indicator.worst_verdict or ""),
                occurrence_count=indicator.occurrence_count,
                detail={
                    "value": indicator.value,
                    "first_seen": indicator.first_seen.isoformat(),
                    "last_seen": indicator.last_seen.isoformat(),
                    "occurrence_count": indicator.occurrence_count,
                    "worst_verdict": indicator.worst_verdict,
                    "worst_verdict_meaning": (
                        "The highest verdict assigned to any scan that referenced "
                        "this indicator. A styling hint, not a reputation score."
                    ),
                },
            )
        src = f"scan:{link.scan_id}"
        if src not in nodes:
            continue
        eid = f"{link.scan_id}-{nid}-{link.relationship_type}"
        edges[eid] = GraphEdge(
            id=eid,
            source=src,
            target=nid,
            relationship=link.relationship_type,  # type: ignore[arg-type]
            evidence_note=link.evidence_note,
        )

    # --- Indicator -> indicator edges, only where both ends are present ---
    present_ids = {
        n.detail.get("value"): n.id for n in nodes.values() if n.type != "scan"
    }
    if present_ids:
        rel_query = select(IndicatorRelationship, ExtractedIndicator).join(
            ExtractedIndicator, IndicatorRelationship.source_id == ExtractedIndicator.id
        )
        for rel, source_ind in db.execute(rel_query).all():
            target_ind = db.get(ExtractedIndicator, rel.target_id)
            if target_ind is None:
                continue
            src_id = f"{source_ind.kind}:{source_ind.value}"
            tgt_id = f"{target_ind.kind}:{target_ind.value}"
            if src_id not in nodes or tgt_id not in nodes:
                continue
            eid = f"{src_id}-{tgt_id}-{rel.relationship_type}"
            edges[eid] = GraphEdge(
                id=eid,
                source=src_id,
                target=tgt_id,
                relationship=rel.relationship_type,  # type: ignore[arg-type]
                evidence_note=rel.evidence_note,
                confidence=rel.confidence,
            )

    # Drop orphaned scan nodes when a filter removed all their indicators, so a
    # filtered view does not show a field of unconnected dots.
    if kinds or search or min_occurrences > 1:
        connected = {e.source for e in edges.values()} | {e.target for e in edges.values()}
        nodes = {k: v for k, v in nodes.items() if k in connected or v.type != "scan"}

    return GraphResponse(
        nodes=list(nodes.values()),
        edges=list(edges.values()),
        truncated=truncated,
        node_limit=node_limit,
        includes_demo_data=any(
            n.detail.get("is_demo") for n in nodes.values() if n.type == "scan"
        ),
        relationship_legend=RELATIONSHIP_LEGEND,
    )


def indicator_neighbourhood(db: Session, kind: str, value: str) -> dict[str, Any]:
    """Every scan that referenced one indicator, for the node detail panel."""
    indicator = db.scalar(
        select(ExtractedIndicator).where(
            ExtractedIndicator.kind == kind,
            ExtractedIndicator.value == value.strip().lower(),
        )
    )
    if indicator is None:
        return {}

    rows = db.execute(
        select(ScanIndicator, Scan)
        .join(Scan, ScanIndicator.scan_id == Scan.id)
        .where(ScanIndicator.indicator_id == indicator.id)
        .order_by(Scan.created_at.desc())
        .limit(50)
    ).all()

    return {
        "indicator": {
            "id": str(indicator.id),
            "kind": indicator.kind,
            "value": indicator.value,
            "display_value": indicator.display_value,
            "first_seen": indicator.first_seen.isoformat(),
            "last_seen": indicator.last_seen.isoformat(),
            "occurrence_count": indicator.occurrence_count,
            "worst_verdict": indicator.worst_verdict,
        },
        "scans": [
            {
                "id": str(scan.id),
                "scan_type": scan.scan_type,
                "verdict": scan.verdict,
                "risk_score": scan.risk_score,
                "created_at": scan.created_at.isoformat(),
                "relationship_type": link.relationship_type,
                "evidence_note": link.evidence_note,
                "is_demo": scan.is_demo,
            }
            for link, scan in rows
        ],
    }
