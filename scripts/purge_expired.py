#!/usr/bin/env python3
"""Apply the SCAMX retention policy once.

The backend already runs this every RETENTION_SWEEP_INTERVAL_HOURS (default
24). Use this script instead when that sweep is disabled - for example to run
retention from cron or a Kubernetes CronJob - or to preview what would go.

    python scripts/purge_expired.py --dry-run      # count only, delete nothing
    python scripts/purge_expired.py                # purge using RETENTION_DAYS
    python scripts/purge_expired.py --days 30      # override the window once

What is removed, and what is kept, is documented in
backend/app/services/retention_service.py.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from app.core.config import get_settings  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.services.retention_service import purge_expired  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true", help="count, but delete nothing")
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        help=f"retention window in days (default: RETENTION_DAYS={get_settings().retention_days})",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args()

    if args.days is not None and args.days < 0:
        parser.error("--days must be 0 or more")

    with SessionLocal() as db:
        result = purge_expired(db, retention_days=args.days, dry_run=args.dry_run)

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
        return 0

    if result.skipped_reason:
        print(f"Nothing purged: {result.skipped_reason}")
        return 0

    verb = "Would remove" if result.dry_run else "Removed"
    print(f"Retention window: {result.retention_days} days (cutoff {result.cutoff:%Y-%m-%d %H:%M} UTC)")
    print(f"{verb} {result.scans_deleted} scan(s) and their evidence")
    print(f"{verb} {result.reports_deleted} pending/rejected community report(s)")
    if not result.dry_run:
        print(
            f"Indicators: {result.indicators_removed} removed (no remaining scans), "
            f"{result.indicators_updated} recounted"
        )
    print("Kept: demo scans and operator-verified reports.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
