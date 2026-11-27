"""Dashboard analytics.

Every figure is a direct aggregate over the `scans` table in this deployment.
There are no global, live or third-party threat statistics anywhere in SCAMX -
if a number appears on the dashboard, this function computed it from rows the
user's own scans created. Demo rows are counted separately and excluded from
totals so the dashboard never inflates itself with seed data.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.analyzers.scam_categories import CATEGORY_BY_CODE
from app.db.base import utcnow
from app.db.models import (
    CommunityReport,
    ExtractedIndicator,
    ReportStatus,
    Scan,
    Verdict,
)
from app.schemas.intelligence import (
    AnalyticsOverview,
    CategoryCount,
    DailyCount,
    TypeCount,
    VerdictCount,
)


def overview(db: Session, days: int = 14) -> AnalyticsOverview:
    """Aggregate scan activity over the trailing `days` window."""
    real = Scan.is_demo.is_(False)

    total = db.scalar(select(func.count()).select_from(Scan).where(real)) or 0
    demo_count = (
        db.scalar(select(func.count()).select_from(Scan).where(Scan.is_demo.is_(True))) or 0
    )

    verdicts = [
        VerdictCount(verdict=v, count=c)
        for v, c in db.execute(
            select(Scan.verdict, func.count())
            .where(real)
            .group_by(Scan.verdict)
            .order_by(func.count().desc())
        ).all()
    ]

    types = [
        TypeCount(scan_type=t, count=c)
        for t, c in db.execute(
            select(Scan.scan_type, func.count())
            .where(real)
            .group_by(Scan.scan_type)
            .order_by(func.count().desc())
        ).all()
    ]

    categories = [
        CategoryCount(
            category=code,
            label=(CATEGORY_BY_CODE[code].label if code in CATEGORY_BY_CODE else code),
            count=count,
        )
        for code, count in db.execute(
            select(Scan.scam_category, func.count())
            .where(real, Scan.scam_category.is_not(None))
            .group_by(Scan.scam_category)
            .order_by(func.count().desc())
            .limit(8)
        ).all()
    ]

    # Daily buckets. func.date() works on both SQLite and PostgreSQL.
    since = utcnow() - timedelta(days=days)
    daily_rows = db.execute(
        select(
            func.date(Scan.created_at).label("day"),
            func.count().label("total"),
            func.sum(case((Scan.verdict == Verdict.DANGEROUS, 1), else_=0)),
            func.sum(case((Scan.verdict == Verdict.SUSPICIOUS, 1), else_=0)),
            func.sum(case((Scan.verdict == Verdict.SAFE, 1), else_=0)),
            func.sum(case((Scan.verdict == Verdict.INSUFFICIENT_EVIDENCE, 1), else_=0)),
        )
        .where(real, Scan.created_at >= since)
        .group_by(func.date(Scan.created_at))
        .order_by(func.date(Scan.created_at))
    ).all()

    daily = [
        DailyCount(
            date=str(day),
            total=int(tot or 0),
            dangerous=int(dang or 0),
            suspicious=int(susp or 0),
            safe=int(safe or 0),
            insufficient=int(insuf or 0),
        )
        for day, tot, dang, susp, safe, insuf in daily_rows
    ]

    mean_risk = db.scalar(select(func.avg(Scan.risk_score)).where(real))
    durations = sorted(
        d for (d,) in db.execute(select(Scan.duration_ms).where(real)).all() if d
    )
    median_duration = durations[len(durations) // 2] if durations else None

    distinct_indicators = (
        db.scalar(select(func.count()).select_from(ExtractedIndicator)) or 0
    )
    pending_reports = (
        db.scalar(
            select(func.count())
            .select_from(CommunityReport)
            .where(CommunityReport.status == ReportStatus.PENDING)
        )
        or 0
    )

    return AnalyticsOverview(
        total_scans=total,
        demo_scans_excluded=demo_count,
        verdict_distribution=verdicts,
        type_distribution=types,
        top_categories=categories,
        daily=daily,
        mean_risk_score=round(float(mean_risk), 2) if mean_risk is not None else None,
        median_duration_ms=median_duration,
        distinct_indicators=distinct_indicators,
        community_reports_pending=pending_reports,
        data_scope=(
            "All figures are aggregates of scans performed in this deployment. "
            "SCAMX does not display global or third-party threat statistics. "
            f"{demo_count} demo scan(s) are excluded from these totals."
        ),
    )
