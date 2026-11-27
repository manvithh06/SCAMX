"""Community-report moderation and the verified-report trust boundary.

The properties under test:

* moderation is OFF unless a token is configured, and a wrong token is refused;
* only VERIFIED reports reach the risk engine - pending and rejected never do;
* a verified report adds one capped, provenance-labelled evidence item to scans
  made *after* verification, and never rewrites an existing verdict.
"""
from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.services.community_service import VERIFIED_REPORT_WEIGHT

TOKEN = "test-moderation-token"


@pytest.fixture
def moderation_on(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.setattr(get_settings(), "moderation_token", TOKEN)
    yield TOKEN


def _report(client: TestClient, kind: str, value: str, **extra) -> dict:
    res = client.post(
        "/api/v1/reports", json={"indicator_kind": kind, "indicator_value": value, **extra}
    )
    assert res.status_code == 201, res.text
    return res.json()


def _moderate(client: TestClient, report_id: str, status: str, token: str | None = TOKEN):
    headers = {"X-Moderation-Token": token} if token is not None else {}
    return client.patch(
        f"/api/v1/reports/{report_id}", json={"status": status}, headers=headers
    )


def _community(scan: dict) -> list[dict]:
    return [e for e in scan["evidence"] if e["source"] == "community"]


# --- Access control --------------------------------------------------------
def test_moderation_is_disabled_without_a_configured_token(client: TestClient):
    assert not get_settings().moderation_enabled
    report = _report(client, "domain", "moderation-off.example")
    res = _moderate(client, report["id"], "verified")
    assert res.status_code == 503
    assert res.json()["error"]["code"] == "capability_unavailable"


def test_missing_or_wrong_token_is_refused(client: TestClient, moderation_on: str):
    report = _report(client, "domain", "wrong-token.example")
    for token in (None, "", "not-the-token"):
        res = _moderate(client, report["id"], "verified", token=token)
        assert res.status_code == 401, token
        assert res.json()["error"]["code"] == "unauthorized"
    # And nothing changed.
    listed = client.get("/api/v1/reports", params={"status": "verified"}).json()
    assert report["id"] not in {r["id"] for r in listed["items"]}


def test_public_config_reports_moderation_capability(client: TestClient, moderation_on):
    caps = client.get("/api/v1/config/public").json()["capabilities"]
    assert caps["moderation"] is True
    assert TOKEN not in client.get("/api/v1/config/public").text


def test_cors_preflight_allows_the_moderation_header(client: TestClient):
    res = client.options(
        "/api/v1/reports/x",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "x-moderation-token,content-type",
        },
    )
    assert res.status_code == 200
    assert "PATCH" in res.headers["access-control-allow-methods"]


# --- State transitions -----------------------------------------------------
def test_verify_records_time_note_and_status_specific_disclaimer(
    client: TestClient, moderation_on: str
):
    report = _report(client, "domain", "verify-me.example", category="kyc_update")
    assert "unverified" in report["disclaimer"]
    assert report["moderated_at"] is None

    res = client.patch(
        f"/api/v1/reports/{report['id']}",
        json={"status": "verified", "note": "Matches a known template"},
        headers={"X-Moderation-Token": TOKEN},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "verified"
    assert body["moderated_at"] is not None
    assert body["moderation_note"] == "Matches a known template"
    assert "not an external threat feed" in body["disclaimer"]

    # Reversible: back to pending.
    back = _moderate(client, report["id"], "pending").json()
    assert back["status"] == "pending"


def test_duplicate_cannot_be_assigned_by_hand(client: TestClient, moderation_on: str):
    report = _report(client, "domain", "no-manual-dup.example")
    res = _moderate(client, report["id"], "duplicate")
    assert res.status_code == 422


def test_unknown_report_is_404(client: TestClient, moderation_on: str):
    res = _moderate(client, str(uuid.uuid4()), "verified")
    assert res.status_code == 404


# --- Trust boundary into the risk engine -----------------------------------
def test_pending_and_rejected_reports_never_reach_a_scan(
    client: TestClient, moderation_on: str
):
    url = "http://pending-or-rejected.example/account"
    report = _report(client, "url", url)

    pending_scan = client.post("/api/v1/scans/url", json={"url": url}).json()
    assert _community(pending_scan) == []

    _moderate(client, report["id"], "rejected")
    rejected_scan = client.post("/api/v1/scans/url", json={"url": url}).json()
    assert _community(rejected_scan) == []
    assert rejected_scan["risk_score"] == pending_scan["risk_score"]


def test_verified_report_adds_one_capped_labelled_item(
    client: TestClient, moderation_on: str
):
    url = "http://verified-report-target.example/login"
    before = client.post("/api/v1/scans/url", json={"url": url}).json()

    report = _report(client, "url", url)
    assert _moderate(client, report["id"], "verified").status_code == 200

    after = client.post("/api/v1/scans/url", json={"url": url}).json()
    items = _community(after)
    assert len(items) == 1
    item = items[0]
    assert item["code"] == "community.verified_report"
    assert item["weight"] == VERIFIED_REPORT_WEIGHT
    assert "not an external threat feed" in item["detail"]

    delta = after["risk_score"] - before["risk_score"]
    assert 0 < delta <= VERIFIED_REPORT_WEIGHT

    # The earlier scan is history and is not rewritten.
    reread = client.get(f"/api/v1/scans/{before['id']}").json()
    assert reread["risk_score"] == before["risk_score"]
    assert _community(reread) == []


def test_verified_report_alone_cannot_flag_a_clean_url(
    client: TestClient, moderation_on: str
):
    """The community family's cap sits below the SUSPICIOUS band.

    So a scan with no other risk evidence stays SAFE even when its indicator
    has a verified report: moderation corroborates, it does not convict.
    """
    from app.services.risk_engine import SAFE_MAX

    assert VERIFIED_REPORT_WEIGHT < SAFE_MAX
    url = "https://www.plain-and-quiet.com/"
    baseline = client.post("/api/v1/scans/url", json={"url": url}).json()
    assert baseline["verdict"] == "SAFE" and baseline["risk_score"] == 0

    report = _report(client, "domain", "plain-and-quiet.com")
    _moderate(client, report["id"], "verified")
    scan = client.post("/api/v1/scans/url", json={"url": url}).json()
    assert _community(scan)
    assert scan["verdict"] == "SAFE"


def test_domain_report_matches_links_and_senders_in_text_scans(
    client: TestClient, moderation_on: str
):
    # A real public suffix, so `track.` is parsed as a subdomain. (`.example`
    # is not on the Public Suffix List, so every label would count as the
    # registered domain.) Fictional name.
    report = _report(client, "domain", "reported-courier-demo.in")
    _moderate(client, report["id"], "verified")

    sms = client.post(
        "/api/v1/scans/sms",
        json={"text": "Your parcel is held. Pay the fee at http://track.reported-courier-demo.in/p"},
    ).json()
    assert len(_community(sms)) == 1

    email = (
        "From: Courier <noreply@reported-courier-demo.in>\n"
        "To: you@example.org\nSubject: Delivery update\n\n"
        "Your delivery is scheduled for tomorrow.\n"
    )
    scanned = client.post("/api/v1/scans/email", json={"content": email}).json()
    assert len(_community(scanned)) == 1


def test_phone_report_matches_across_formatting(client: TestClient, moderation_on: str):
    report = _report(client, "phone_number", "+91 98765 01234")
    _moderate(client, report["id"], "verified")
    sms = client.post(
        "/api/v1/scans/sms",
        json={"text": "Your account is blocked. Call 09876501234 now to restore it."},
    ).json()
    assert len(_community(sms)) == 1


def test_multiple_matches_are_listed_but_weighted_once(
    client: TestClient, moderation_on: str
):
    for kind, value in (
        ("domain", "double-match.example"),
        ("url", "http://double-match.example/pay"),
    ):
        _moderate(client, _report(client, kind, value)["id"], "verified")
    scan = client.post(
        "/api/v1/scans/url", json={"url": "http://double-match.example/pay"}
    ).json()
    items = _community(scan)
    assert len(items) == 2
    assert sum(i["weight"] for i in items) == VERIFIED_REPORT_WEIGHT
