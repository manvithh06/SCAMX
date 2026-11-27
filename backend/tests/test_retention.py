"""Deletion integrity and the retention reaper.

Every deletion path must leave the graph's aggregates true: an indicator's
count, verdict hint and first/last-seen describe the scans that still exist,
and an indicator no scan references is gone.
"""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import (
    CommunityReport,
    ExtractedIndicator,
    IndicatorRelationship,
    Scan,
    ScanEvidence,
)
from app.services.retention_service import delete_scans, purge_expired


def _indicator(db: Session, kind: str, value: str) -> ExtractedIndicator | None:
    db.expire_all()
    return db.scalar(
        select(ExtractedIndicator).where(
            ExtractedIndicator.kind == kind, ExtractedIndicator.value == value
        )
    )


def _scan_url(client: TestClient, url: str) -> dict:
    res = client.post("/api/v1/scans/url", json={"url": url})
    assert res.status_code == 200, res.text
    return res.json()


def _age(db: Session, scan_id: str, days: int) -> None:
    scan = db.get(Scan, uuid.UUID(scan_id))
    scan.created_at = utcnow() - timedelta(days=days)
    db.commit()


# --- delete_scans ----------------------------------------------------------
def test_deleting_one_of_two_scans_recounts_the_shared_indicator(
    client: TestClient, db: Session
):
    domain = "shared-retention-demo.in"
    dangerous = _scan_url(client, f"http://sbi-kyc-{domain[:-3]}.in/verify-account-login")
    benign_a = _scan_url(client, f"https://{domain}/")
    benign_b = _scan_url(client, f"https://{domain}/about")
    node = _indicator(db, "domain", domain)
    assert node is not None and node.occurrence_count == 2
    assert dangerous["id"]  # unrelated scan, must survive untouched

    res = client.delete(f"/api/v1/scans/{benign_a['id']}")
    assert res.status_code == 204

    node = _indicator(db, "domain", domain)
    assert node is not None
    assert node.occurrence_count == 1
    remaining = db.get(Scan, uuid.UUID(benign_b["id"]))
    assert node.first_seen == remaining.created_at == node.last_seen


def test_worst_verdict_is_recomputed_when_the_worst_scan_goes(
    client: TestClient, db: Session
):
    phone = "+919876512340"
    bad = client.post(
        "/api/v1/scans/sms",
        json={
            "text": "Your SBI KYC is pending and the account will be BLOCKED today. "
            "Share the OTP with our officer on +91 98765 12340 immediately."
        },
    ).json()
    fine = client.post(
        "/api/v1/scans/sms",
        json={"text": "Hi, this is the plumber. I can come on Tuesday, call me on +91 98765 12340."},
    ).json()
    assert bad["verdict"] in {"DANGEROUS", "SUSPICIOUS"}
    assert _indicator(db, "phone_number", phone).worst_verdict == bad["verdict"]

    client.delete(f"/api/v1/scans/{bad['id']}")
    node = _indicator(db, "phone_number", phone)
    assert node.occurrence_count == 1
    assert node.worst_verdict == fine["verdict"]


def test_deleting_the_only_scan_removes_its_indicators_and_edges(
    client: TestClient, db: Session
):
    url = "http://hdfc-netbanking-retention.co.in/login"
    scan = _scan_url(client, url)
    domain_node = _indicator(db, "domain", "hdfc-netbanking-retention.co.in")
    assert domain_node is not None
    domain_id = domain_node.id
    edges_before = db.scalar(
        select(func.count()).select_from(IndicatorRelationship).where(
            (IndicatorRelationship.source_id == domain_id)
            | (IndicatorRelationship.target_id == domain_id)
        )
    )
    assert edges_before > 0  # url->domain and domain->brand

    client.delete(f"/api/v1/scans/{scan['id']}")

    assert _indicator(db, "domain", "hdfc-netbanking-retention.co.in") is None
    assert _indicator(db, "url", url) is None
    assert db.scalar(
        select(func.count()).select_from(IndicatorRelationship).where(
            (IndicatorRelationship.source_id == domain_id)
            | (IndicatorRelationship.target_id == domain_id)
        )
    ) == 0
    assert db.scalar(
        select(func.count()).select_from(ScanEvidence).where(
            ScanEvidence.scan_id == uuid.UUID(scan["id"])
        )
    ) == 0
    # A shared node (the brand) referenced by other scans would survive; one
    # referenced by nobody else must not.
    for node in db.scalars(select(ExtractedIndicator)):
        assert node.occurrence_count >= 1


def test_indicator_endpoint_404s_after_its_last_scan_is_deleted(client: TestClient):
    scan = _scan_url(client, "http://lonely-indicator-demo.co.in/pay")
    path = "/api/v1/intelligence/indicators/domain/lonely-indicator-demo.co.in"
    assert client.get(path).status_code == 200
    client.delete(f"/api/v1/scans/{scan['id']}")
    assert client.get(path).status_code == 404


def test_delete_scans_with_no_ids_is_a_no_op(db: Session):
    result = delete_scans(db, [])
    assert result.scans_deleted == 0


# --- purge_expired ---------------------------------------------------------
def test_purge_removes_only_expired_non_demo_scans(client: TestClient, db: Session):
    old = _scan_url(client, "http://old-scan-retention.co.in/a")
    recent = _scan_url(client, "http://recent-scan-retention.co.in/a")
    old_demo = client.post(
        "/api/v1/scans/url", json={"url": "http://old-demo-retention.co.in/a", "is_demo": True}
    ).json()
    _age(db, old["id"], 120)
    _age(db, old_demo["id"], 120)

    result = purge_expired(db, retention_days=90)

    assert result.scans_deleted >= 1
    db.expire_all()
    assert db.get(Scan, uuid.UUID(old["id"])) is None
    assert db.get(Scan, uuid.UUID(recent["id"])) is not None
    assert db.get(Scan, uuid.UUID(old_demo["id"])) is not None
    assert _indicator(db, "domain", "old-scan-retention.co.in") is None
    assert _indicator(db, "domain", "recent-scan-retention.co.in") is not None


def test_purge_keeps_verified_reports_and_drops_old_unmoderated_ones(db: Session):
    old = utcnow() - timedelta(days=200)

    def report(value: str, status: str, created) -> uuid.UUID:
        row = CommunityReport(
            indicator_kind="domain",
            indicator_value=value,
            indicator_fingerprint=uuid.uuid4().hex,
            status=status,
            created_at=created,
        )
        db.add(row)
        db.commit()
        return row.id

    old_pending = report("old-pending.example", "pending", old)
    old_rejected = report("old-rejected.example", "rejected", old)
    old_verified = report("old-verified.example", "verified", old)
    new_pending = report("new-pending.example", "pending", utcnow())

    result = purge_expired(db, retention_days=90)
    assert result.reports_deleted >= 2

    db.expire_all()
    assert db.get(CommunityReport, old_pending) is None
    assert db.get(CommunityReport, old_rejected) is None
    assert db.get(CommunityReport, old_verified) is not None
    assert db.get(CommunityReport, new_pending) is not None


def test_dry_run_counts_without_deleting(client: TestClient, db: Session):
    scan = _scan_url(client, "http://dry-run-retention.co.in/a")
    _age(db, scan["id"], 400)

    result = purge_expired(db, retention_days=365, dry_run=True)
    assert result.dry_run and result.scans_deleted >= 1
    db.expire_all()
    assert db.get(Scan, uuid.UUID(scan["id"])) is not None

    purge_expired(db, retention_days=365)
    db.expire_all()
    assert db.get(Scan, uuid.UUID(scan["id"])) is None


def test_zero_retention_keeps_everything(client: TestClient, db: Session):
    scan = _scan_url(client, "http://keep-forever-retention.co.in/a")
    _age(db, scan["id"], 5000)
    result = purge_expired(db, retention_days=0)
    assert result.skipped_reason and result.scans_deleted == 0
    db.expire_all()
    assert db.get(Scan, uuid.UUID(scan["id"])) is not None


def test_purge_is_idempotent(db: Session):
    purge_expired(db, retention_days=30)
    again = purge_expired(db, retention_days=30)
    assert again.scans_deleted == 0 and again.reports_deleted == 0


def test_health_reports_retention_state(client: TestClient):
    checks = client.get("/api/v1/health").json()["checks"]
    # The test environment disables the background sweep.
    assert "background sweep off" in checks["retention"]
    privacy = client.get("/api/v1/config/public").json()["privacy"]
    assert privacy["retention_sweep_interval_hours"] == 0


def test_purge_heals_orphans_left_by_earlier_versions(db: Session):
    """Pre-service deletes left indicators with no scan; the sweep removes them."""
    orphan = ExtractedIndicator(kind="domain", value="legacy-orphan.example", occurrence_count=3)
    db.add(orphan)
    db.commit()
    orphan_id = orphan.id

    result = purge_expired(db, retention_days=90)
    assert result.indicators_removed >= 1
    db.expire_all()
    assert db.get(ExtractedIndicator, orphan_id) is None
