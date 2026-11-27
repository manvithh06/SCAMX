"""Community reporting endpoints.

Moderation posture: a report is evidence that *someone said something*, never
evidence that an indicator is malicious. Reports are created as PENDING, are
deduplicated by indicator fingerprint, and are never consulted by the risk
engine unless an operator has explicitly marked them VERIFIED.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyzers.extractors import hash_identifier, normalize_phone
from app.api.deps import client_fingerprint
from app.core.config import get_settings
from app.core.errors import ValidationError
from app.core.rate_limit import report_limit
from app.db.base import utcnow
from app.db.models import CommunityReport, ReportStatus
from app.db.session import get_db
from app.schemas.common import Page
from app.schemas.intelligence import ReportCreateRequest, ReportOut

router = APIRouter(prefix="/reports", tags=["community reports"])

# Abuse control: a single client may file this many reports per window.
_MAX_REPORTS_PER_CLIENT_PER_DAY = 50


def _normalise_indicator(kind: str, value: str) -> str:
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
    normalized = _normalise_indicator(payload.indicator_kind, payload.indicator_value)
    if not normalized:
        raise ValidationError("The indicator value could not be normalised.")

    fingerprint = hash_identifier(
        f"{payload.indicator_kind}:{normalized}", settings.fingerprint_salt
    )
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
