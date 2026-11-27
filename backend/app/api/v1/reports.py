"""Community reporting endpoints.

Moderation posture: a report is evidence that *someone said something*, never
evidence that an indicator is malicious. Reports are created as PENDING, are
deduplicated by indicator fingerprint, and are never consulted by the risk
engine unless an operator has explicitly marked them VERIFIED.

Moderation is gated by a shared secret, `MODERATION_TOKEN`. SCAMX has no user
accounts, so with no token configured the moderation endpoint is disabled
rather than open - otherwise anyone could promote their own report.
"""
from __future__ import annotations

import hmac
import uuid

from fastapi import APIRouter, Depends, Header, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyzers.extractors import hash_identifier
from app.api.deps import client_fingerprint
from app.core.config import get_settings
from app.core.errors import (
    AuthenticationError,
    CapabilityUnavailableError,
    NotFoundError,
    ValidationError,
)
from app.core.rate_limit import default_limit, report_limit
from app.db.base import utcnow
from app.db.models import CommunityReport, ExtractedIndicator, ReportStatus
from app.db.session import get_db
from app.schemas.common import Page
from app.schemas.intelligence import ReportCreateRequest, ReportModerateRequest, ReportOut
from app.services.community_service import (
    VERIFIED_REPORT_WEIGHT,
    normalise_indicator,
    report_fingerprint,
)

router = APIRouter(prefix="/reports", tags=["community reports"])

# Abuse control: a single client may file this many reports per window.
_MAX_REPORTS_PER_CLIENT_PER_DAY = 50


_DISCLAIMERS = {
    ReportStatus.PENDING: (
        "Community reports are unverified user submissions. They do not establish "
        "that an indicator is malicious and never change a scan verdict."
    ),
    ReportStatus.VERIFIED: (
        "An operator of this deployment reviewed and verified this report. New "
        "scans naming this indicator receive one community evidence item worth "
        f"at most {VERIFIED_REPORT_WEIGHT:.0f} points - this is local moderation, "
        "not an external threat feed."
    ),
    ReportStatus.REJECTED: (
        "An operator reviewed this report and rejected it. It has no effect on "
        "any scan."
    ),
    ReportStatus.DUPLICATE: (
        "This report duplicates another and has no effect on any scan."
    ),
}


def _to_out(report: CommunityReport) -> ReportOut:
    return ReportOut(
        id=report.id,
        created_at=report.created_at,
        indicator_kind=report.indicator_kind,
        indicator_value=report.indicator_value,
        category=report.category,
        context=report.context,
        status=report.status,  # type: ignore[arg-type]
        report_count=report.report_count,
        duplicate_of_id=report.duplicate_of_id,
        moderated_at=report.moderated_at,
        moderation_note=report.moderation_note,
        disclaimer=_DISCLAIMERS.get(report.status, _DISCLAIMERS[ReportStatus.PENDING]),
    )


@router.post(
    "",
    dependencies=[Depends(report_limit)],
    response_model=ReportOut,
    status_code=201,
    summary="Report a suspicious indicator",
    description=(
        "Creates a PENDING report. Duplicate submissions of the same indicator "
        "increment a counter on the original rather than creating new rows. "
        "Reports never change a scan verdict."
    ),
)
async def create_report(
    request: Request, payload: ReportCreateRequest, db: Session = Depends(get_db)
) -> ReportOut:
    settings = get_settings()
    normalized = normalise_indicator(payload.indicator_kind, payload.indicator_value)
    if not normalized:
        raise ValidationError("The indicator value could not be normalised.")

    fingerprint = report_fingerprint(payload.indicator_kind, normalized)
    reporter = hash_identifier(client_fingerprint(request), settings.fingerprint_salt)

    recent = db.scalar(
        select(func.count())
        .select_from(CommunityReport)
        .where(
            CommunityReport.reporter_hash == reporter,
            CommunityReport.created_at >= utcnow().replace(hour=0, minute=0, second=0),
        )
    ) or 0
    if recent >= _MAX_REPORTS_PER_CLIENT_PER_DAY:
        raise ValidationError(
            "Daily report limit reached for this client. This limit exists to "
            "prevent one source from flooding the report queue."
        )

    existing = db.scalar(
        select(CommunityReport).where(
            CommunityReport.indicator_fingerprint == fingerprint,
            CommunityReport.duplicate_of_id.is_(None),
        )
    )
    if existing is not None:
        existing.report_count += 1
        # Keep the first explanatory context; append nothing from untrusted input.
        db.commit()
        db.refresh(existing)
        return _to_out(existing)

    report = CommunityReport(
        indicator_kind=payload.indicator_kind,
        indicator_value=normalized[:512],
        indicator_fingerprint=fingerprint,
        category=payload.category,
        context=payload.context,
        status=ReportStatus.PENDING,
        reporter_hash=reporter,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return _to_out(report)


@router.get("", response_model=Page[ReportOut], summary="List community reports")
async def list_reports(
    db: Session = Depends(get_db),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = Query(default=None),
    kind: str | None = Query(default=None),
) -> Page[ReportOut]:
    conditions = []
    if status:
        conditions.append(CommunityReport.status == status)
    if kind:
        conditions.append(CommunityReport.indicator_kind == kind)

    total = (
        db.scalar(select(func.count()).select_from(CommunityReport).where(*conditions))
        or 0
    )
    rows = db.scalars(
        select(CommunityReport)
        .where(*conditions)
        .order_by(CommunityReport.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return Page[ReportOut](
        items=[_to_out(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=offset + len(rows) < total,
    )


def _require_moderator(token: str | None) -> None:
    settings = get_settings()
    if not settings.moderation_enabled:
        raise CapabilityUnavailableError(
            "Moderation is disabled on this deployment. Set MODERATION_TOKEN in "
            "the backend environment to enable it."
        )
    supplied = (token or "").encode()
    expected = settings.moderation_token.strip().encode()
    # Constant-time comparison so the token cannot be recovered by timing.
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise AuthenticationError("Missing or invalid moderation token.")


@router.patch(
    "/{report_id}",
    dependencies=[Depends(default_limit)],
    response_model=ReportOut,
    summary="Moderate a community report",
    description=(
        "Sets a report to `verified`, `rejected` or back to `pending`. Requires "
        "the `X-Moderation-Token` header to match `MODERATION_TOKEN`; returns 503 "
        "when moderation is not configured. Only VERIFIED reports are ever read "
        "by the risk engine, and only for scans made after verification - "
        "existing scan verdicts are never rewritten."
    ),
)
async def moderate_report(
    report_id: uuid.UUID,
    payload: ReportModerateRequest,
    db: Session = Depends(get_db),
    x_moderation_token: str | None = Header(default=None),
) -> ReportOut:
    _require_moderator(x_moderation_token)

    report = db.get(CommunityReport, report_id)
    if report is None:
        raise NotFoundError("No community report with that id.")
    if report.status == ReportStatus.DUPLICATE:
        raise ValidationError(
            "Duplicate reports are grouped under their original. Moderate the "
            "original report instead."
        )

    report.status = payload.status
    report.moderation_note = payload.note
    report.moderated_at = utcnow()

    # Link to the graph node for this indicator when one exists, so operators
    # can see which scans named it. Purely navigational.
    if report.linked_indicator_id is None:
        indicator = db.scalar(
            select(ExtractedIndicator).where(
                ExtractedIndicator.kind == report.indicator_kind,
                ExtractedIndicator.value == report.indicator_value,
            )
        )
        if indicator is not None:
            report.linked_indicator_id = indicator.id

    db.commit()
    db.refresh(report)
    return _to_out(report)
