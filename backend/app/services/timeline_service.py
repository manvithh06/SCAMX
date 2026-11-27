"""Investigation timeline: what this deployment's records say happened, in order.

Every event is a timestamped database row - a scan, a community report, a
moderation decision, a feedback submission. Nothing is inferred, estimated or
fetched. In particular, "first seen" means *first seen by this deployment*: an
indicator with no earlier event is not "new on the internet", only new here.

Indicator values are returned in their own field and never interpolated into
`title`/`detail`, so clients can render the attacker-controlled part through
their untrusted-text path.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    CommunityReport,
    IndicatorKind,
    Scan,
    ScanFeedback,
    ScanIndicator,
)
from app.services.community_service import candidate_fingerprints

# Brand and category nodes are shared by thousands of unrelated scans; "first
# seen" on them would be noise, not intelligence.
_TRACKED_KINDS = {
    IndicatorKind.DOMAIN: "Domain",
    IndicatorKind.URL: "Link",
    IndicatorKind.PHONE_NUMBER: "Phone number",
    IndicatorKind.EMAIL_ADDRESS: "Email / payment address",
    IndicatorKind.FINGERPRINT: "Message template",
}

_FEEDBACK_LABEL = {
    "correct": "Feedback: verdict confirmed correct",
    "false_positive": "Feedback: reported as wrongly flagged",
    "false_negative": "Feedback: reported as a missed scam",
}

# Ordering for events sharing a timestamp: context first, this scan, then
# follow-ups.
_TYPE_ORDER = {
    "indicator_seen_before": 0,
    "report_filed": 1,
    "report_moderated": 2,
    "scan_analysed": 3,
    "feedback": 4,
    "indicator_seen_after": 5,
}


@dataclass(slots=True)
class TimelineEvent:
    at: datetime
    type: str
    title: str
    detail: str | None = None
    indicator_kind: str | None = None
    # UNTRUSTED: derived from submitted content.
    indicator_value: str | None = None
    related_scan_id: uuid.UUID | None = None
    related_is_demo: bool | None = None
    verdict: str | None = None
    is_current_scan: bool = False


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def build_timeline(db: Session, scan: Scan) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []

    # --- This scan ---
    engine = scan.model_name if not scan.heuristic_only and scan.model_name else "rules only"
    events.append(
        TimelineEvent(
            at=scan.created_at,
            type="scan_analysed",
            title=f"This {scan.scan_type} scan was analysed",
            detail=(
                f"Verdict {scan.verdict.replace('_', ' ')}"
                + (f", risk {scan.risk_score}/100" if scan.verdict != "INSUFFICIENT_EVIDENCE" else "")
                + f". Took {scan.duration_ms} ms ({engine})."
            ),
            related_scan_id=scan.id,
            related_is_demo=scan.is_demo,
            verdict=scan.verdict,
            is_current_scan=True,
        )
    )

    # --- Other scans sharing each tracked indicator ---
    tracked = [
        link.indicator
        for link in scan.indicator_links
        if link.indicator is not None and link.indicator.kind in _TRACKED_KINDS
    ]
    seen_ids: set[uuid.UUID] = set()
    for indicator in tracked:
        if indicator.id in seen_ids:
            continue
        seen_ids.add(indicator.id)
        label = _TRACKED_KINDS[indicator.kind]
        value = indicator.display_value or indicator.value
        others = (
            select(Scan)
            .join(ScanIndicator, ScanIndicator.scan_id == Scan.id)
            .where(ScanIndicator.indicator_id == indicator.id, Scan.id != scan.id)
        )
        count_before = db.scalar(
            select(func.count()).select_from(
                others.where(Scan.created_at < scan.created_at).subquery()
            )
        ) or 0
        count_after = db.scalar(
            select(func.count()).select_from(
                others.where(Scan.created_at >= scan.created_at).subquery()
            )
        ) or 0

        if count_before:
            first = db.scalars(
                others.where(Scan.created_at < scan.created_at).order_by(Scan.created_at).limit(1)
            ).first()
            events.append(
                TimelineEvent(
                    at=first.created_at,
                    type="indicator_seen_before",
                    title=f"{label} first seen by this deployment",
                    detail=(
                        f"In an earlier {first.scan_type} scan (verdict "
                        f"{first.verdict.replace('_', ' ')}). "
                        f"{_plural(count_before, 'scan')} referenced it before this one."
                    ),
                    indicator_kind=indicator.kind,
                    indicator_value=value,
                    related_scan_id=first.id,
                    related_is_demo=first.is_demo,
                    verdict=first.verdict,
                )
            )
        if count_after:
            latest = db.scalars(
                others.where(Scan.created_at >= scan.created_at)
                .order_by(Scan.created_at.desc())
                .limit(1)
            ).first()
            events.append(
                TimelineEvent(
                    at=latest.created_at,
                    type="indicator_seen_after",
                    title=f"{label} seen again",
                    detail=(
                        f"{_plural(count_after, 'later scan')} referenced it; the most "
                        f"recent was a {latest.scan_type} scan (verdict "
                        f"{latest.verdict.replace('_', ' ')})."
                    ),
                    indicator_kind=indicator.kind,
                    indicator_value=value,
                    related_scan_id=latest.id,
                    related_is_demo=latest.is_demo,
                    verdict=latest.verdict,
                )
            )

    # --- Community reports naming any of this scan's indicators ---
    by_kind: dict[str, list[str]] = {}
    for link in scan.indicator_links:
        if link.indicator is not None:
            by_kind.setdefault(link.indicator.kind, []).append(link.indicator.value)
    fingerprints = candidate_fingerprints(
        urls=by_kind.get(IndicatorKind.URL, []),
        domains=by_kind.get(IndicatorKind.DOMAIN, []),
        phones=by_kind.get(IndicatorKind.PHONE_NUMBER, []),
        emails=by_kind.get(IndicatorKind.EMAIL_ADDRESS, []),
    )
    if fingerprints:
        for report in db.scalars(
            select(CommunityReport).where(
                CommunityReport.indicator_fingerprint.in_(list(fingerprints))
            )
        ):
            kind, value = fingerprints[report.indicator_fingerprint]
            events.append(
                TimelineEvent(
                    at=report.created_at,
                    type="report_filed",
                    title="Community report filed",
                    detail=(
                        f"{_plural(report.report_count, 'submission')} so far"
                        + (
                            f", reported as {report.category.replace('_', ' ')}"
                            if report.category
                            else ""
                        )
                        + f". Current status: {report.status}. Unverified reports do "
                        "not affect any verdict."
                    ),
                    indicator_kind=kind,
                    indicator_value=report.indicator_value or value,
                )
            )
            if report.moderated_at is not None:
                events.append(
                    TimelineEvent(
                        at=report.moderated_at,
                        type="report_moderated",
                        title=f"Report {report.status} by an operator",
                        detail=(
                            "Scans made after this point receive a capped community "
                            "evidence item for this indicator."
                            if report.status == "verified"
                            else "This report has no effect on any scan."
                        ),
                        indicator_kind=kind,
                        indicator_value=report.indicator_value or value,
                    )
                )

    # --- Feedback on this scan ---
    for fb in db.scalars(
        select(ScanFeedback).where(ScanFeedback.scan_id == scan.id).order_by(ScanFeedback.created_at)
    ):
        events.append(
            TimelineEvent(
                at=fb.created_at,
                type="feedback",
                title=_FEEDBACK_LABEL.get(fb.verdict, "Feedback recorded"),
                detail="Stored for error analysis. It does not change this verdict.",
            )
        )

    events.sort(key=lambda e: (e.at, _TYPE_ORDER.get(e.type, 9)))
    return events
