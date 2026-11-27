"""Scan deletion that keeps the intelligence graph honest, and the retention reaper.

Why deletion needs a service
----------------------------
Deleting a scan row cascades its evidence, feedback and indicator *links*, but
the shared indicator nodes it touched are aggregates over every scan that ever
referenced them: `occurrence_count`, `worst_verdict`, `first_seen`,
`last_seen`. Left alone they go stale - a domain deleted from history would
still read "seen in 3 scans, DANGEROUS" with no scan to back it. Every deletion
path (the API, the reaper, the demo seeder) therefore goes through
`delete_scans`, which recomputes those aggregates from the links that remain
and drops indicators no scan references any more.

Retention policy
----------------
`purge_expired` removes, once older than `RETENTION_DAYS`:

* non-demo scans, with everything derived from them (above);
* community reports still PENDING or REJECTED - unmoderated or dismissed user
  submissions have no reason to outlive the window.

It keeps:

* VERIFIED reports - an operator's deliberate decision, which still affects
  scoring; remove them by moderating them back to pending or rejected;
* demo scans - fictional, contain no user data, and are managed by
  `scripts/seed_demo.py --clear`.

`RETENTION_DAYS=0` disables purging entirely.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.models import (
    CommunityReport,
    ExtractedIndicator,
    IndicatorKind,
    ReportStatus,
    Scan,
    ScanIndicator,
    Verdict,
)

logger = logging.getLogger(__name__)

# Bounded IN-lists: SQLite caps bound parameters, and huge lists are slow on
# any engine.
_BATCH = 500

# Kinds whose `worst_verdict` is maintained. Brand, category and fingerprint
# nodes never carry one (see indicator_service.record_scan_indicators).
_VERDICT_KINDS = frozenset(
    {
        IndicatorKind.DOMAIN,
        IndicatorKind.URL,
        IndicatorKind.PHONE_NUMBER,
        IndicatorKind.EMAIL_ADDRESS,
    }
)
_VERDICT_RANK = {
    Verdict.INSUFFICIENT_EVIDENCE: 0,
    Verdict.SAFE: 1,
    Verdict.SUSPICIOUS: 2,
    Verdict.DANGEROUS: 3,
}


@dataclass(slots=True)
class DeletionResult:
    scans_deleted: int = 0
    indicators_removed: int = 0
    indicators_updated: int = 0


@dataclass(slots=True)
class PurgeResult:
    ran_at: datetime
    retention_days: int
    cutoff: datetime | None
    dry_run: bool
    scans_deleted: int = 0
    indicators_removed: int = 0
    indicators_updated: int = 0
    reports_deleted: int = 0
    skipped_reason: str | None = None

    def as_dict(self) -> dict:
        out = asdict(self)
        out["ran_at"] = self.ran_at.isoformat()
        out["cutoff"] = self.cutoff.isoformat() if self.cutoff else None
        return out


def _chunks(items: Sequence, size: int = _BATCH) -> Iterable[Sequence]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _refresh_indicators(db: Session, indicator_ids: Iterable[uuid.UUID]) -> tuple[int, int]:
    """Recompute aggregates for the given indicators from their remaining links.

    Returns `(removed, updated)`. Indicators with no remaining scan are deleted;
    their indicator-to-indicator edges cascade with them.
    """
    removed = updated = 0
    ids = list(dict.fromkeys(indicator_ids))
    for chunk in _chunks(ids):
        # Per-indicator aggregates over the scans that still reference it.
        rows = db.execute(
            select(
                ScanIndicator.indicator_id,
                func.count(func.distinct(ScanIndicator.scan_id)),
                func.min(Scan.created_at),
                func.max(Scan.created_at),
            )
            .join(Scan, Scan.id == ScanIndicator.scan_id)
            .where(ScanIndicator.indicator_id.in_(chunk))
            .group_by(ScanIndicator.indicator_id)
        ).all()
        stats = {row[0]: row[1:] for row in rows}

        verdicts: dict[uuid.UUID, set[str]] = {}
        for indicator_id, verdict in db.execute(
            select(ScanIndicator.indicator_id, Scan.verdict)
            .join(Scan, Scan.id == ScanIndicator.scan_id)
            .where(ScanIndicator.indicator_id.in_(chunk))
            .distinct()
        ):
            verdicts.setdefault(indicator_id, set()).add(verdict)

        orphans = [i for i in chunk if i not in stats]
        if orphans:
            db.execute(delete(ExtractedIndicator).where(ExtractedIndicator.id.in_(orphans)))
            removed += len(orphans)

        for indicator in db.scalars(
            select(ExtractedIndicator).where(ExtractedIndicator.id.in_(list(stats)))
        ):
            count, first, last = stats[indicator.id]
            indicator.occurrence_count = int(count)
            indicator.first_seen = first
            indicator.last_seen = last
            if indicator.kind in _VERDICT_KINDS:
                seen = verdicts.get(indicator.id, set())
                indicator.worst_verdict = (
                    max(seen, key=lambda v: _VERDICT_RANK.get(v, 0)) if seen else None
                )
            updated += 1
    return removed, updated


def _remove_orphan_indicators(db: Session) -> int:
    orphans = list(
        db.scalars(
            select(ExtractedIndicator.id).where(
                ~ExtractedIndicator.id.in_(select(ScanIndicator.indicator_id))
            )
        )
    )
    for chunk in _chunks(orphans):
        db.execute(delete(ExtractedIndicator).where(ExtractedIndicator.id.in_(chunk)))
    db.commit()
    return len(orphans)


def delete_scans(db: Session, scan_ids: Sequence[uuid.UUID]) -> DeletionResult:
    """Delete scans and keep every indicator they touched consistent.

    Commits. Evidence, feedback and scan-indicator links cascade at the
    database level (foreign keys are enforced on SQLite too; see db.session).
    """
    result = DeletionResult()
    ids = list(dict.fromkeys(scan_ids))
    if not ids:
        return result

    affected: set[uuid.UUID] = set()
    for chunk in _chunks(ids):
        affected.update(
            db.scalars(
                select(ScanIndicator.indicator_id).where(ScanIndicator.scan_id.in_(chunk))
            )
        )
        outcome = db.execute(delete(Scan).where(Scan.id.in_(chunk)))
        result.scans_deleted += outcome.rowcount or 0

    db.flush()
    result.indicators_removed, result.indicators_updated = _refresh_indicators(db, affected)
    db.commit()
    return result


def purge_expired(
    db: Session,
    *,
    retention_days: int | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
) -> PurgeResult:
    """Apply the retention policy described in the module docstring."""
    days = get_settings().retention_days if retention_days is None else retention_days
    now = now or utcnow()
    result = PurgeResult(ran_at=now, retention_days=days, cutoff=None, dry_run=dry_run)

    if days <= 0:
        result.skipped_reason = "RETENTION_DAYS is 0, so data is kept indefinitely."
        return result

    cutoff = now - timedelta(days=days)
    result.cutoff = cutoff

    expired_scans = list(
        db.scalars(
            select(Scan.id).where(Scan.created_at < cutoff, Scan.is_demo.is_(False))
        )
    )
    report_filter = (
        CommunityReport.created_at < cutoff,
        CommunityReport.status.in_([ReportStatus.PENDING, ReportStatus.REJECTED]),
    )

    if dry_run:
        result.scans_deleted = len(expired_scans)
        result.reports_deleted = (
            db.scalar(select(func.count()).select_from(CommunityReport).where(*report_filter))
            or 0
        )
        return result

    deletion = delete_scans(db, expired_scans)
    result.scans_deleted = deletion.scans_deleted
    result.indicators_removed = deletion.indicators_removed
    result.indicators_updated = deletion.indicators_updated

    # Self-healing: indicators with no scan at all. Earlier versions of
    # DELETE /scans/{id} removed the scan without maintaining its indicators,
    # so databases from before this service existed can contain them.
    result.indicators_removed += _remove_orphan_indicators(db)

    # Duplicates point at their original with ON DELETE SET NULL, so removing
    # an original never cascades into reports outside the window.
    outcome = db.execute(delete(CommunityReport).where(*report_filter))
    result.reports_deleted = outcome.rowcount or 0
    db.commit()
    return result


# --------------------------------------------------------------------------
# Background sweep
# --------------------------------------------------------------------------
@dataclass
class SweepState:
    interval_hours: float = 0.0
    last: PurgeResult | None = None
    last_error: str | None = None
    runs: int = field(default=0)


sweep_state = SweepState()


def run_sweep_once() -> PurgeResult | None:
    """One purge in its own session. Never raises: failures are recorded."""
    from app.db.session import SessionLocal

    try:
        with SessionLocal() as db:
            result = purge_expired(db)
    except Exception as exc:  # noqa: BLE001 - a failed sweep must not kill the app
        logger.exception("Retention sweep failed")
        sweep_state.last_error = f"{type(exc).__name__}: {exc}"
        return None

    sweep_state.last = result
    sweep_state.last_error = None
    sweep_state.runs += 1
    if result.skipped_reason:
        logger.info("Retention sweep skipped: %s", result.skipped_reason)
    else:
        logger.info(
            "Retention sweep: removed %d scans, %d indicators, %d reports older than %d days",
            result.scans_deleted,
            result.indicators_removed,
            result.reports_deleted,
            result.retention_days,
        )
    return result


async def sweep_forever(interval_hours: float) -> None:
    """Run a sweep now, then every `interval_hours`, until cancelled.

    Database work runs in a worker thread so it never blocks the event loop.
    Concurrent sweeps from several replicas are harmless: deletes are
    idempotent and each replica only removes rows already past the cutoff.
    """
    sweep_state.interval_hours = interval_hours
    while True:
        await asyncio.to_thread(run_sweep_once)
        await asyncio.sleep(interval_hours * 3600)
