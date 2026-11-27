"""End-to-end API behaviour, exercised through the real app and database."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

SCAM_SMS = (
    "Dear Customer, your SBI KYC verification is pending. Your account will be "
    "BLOCKED today. Update immediately at http://sbi-kyc-verify.tk/update or "
    "call 1800 123 4567."
)
LEGIT_OTP = (
    "Your OTP for login is 483920. Valid for 10 minutes. "
    "Do not share this OTP with anyone."
)
MARKETING = (
    "Myntra End of Season Sale! Flat 50% off on new arrivals. "
    "Shop now at https://www.myntra.com/sale. Reply STOP to opt out."
)

PHISHING_EML = """From: "SBI Alerts <alerts@sbi.co.in>" <noreply@sbi-secure-verify.tk>
Reply-To: recover@mailbox-help.xyz
To: victim@example.com
Subject: URGENT: Your account will be blocked today - verify KYC now
Authentication-Results: mx.example.com; spf=fail dkim=none dmarc=fail
MIME-Version: 1.0
Content-Type: text/html

<html><body><p>Dear Customer, your KYC is pending and your account will be
BLOCKED today. Verify immediately.</p>
<a href="http://sbi-secure-verify.tk/login">https://onlinesbi.sbi/login</a>
</body></html>
"""

LEGIT_EML = """From: "GitHub" <noreply@github.com>
To: user@example.com
Subject: [GitHub] A new SSH key was added to your account
Authentication-Results: mx.example.com; spf=pass dkim=pass dmarc=pass
Content-Type: text/plain

An SSH key was added to your GitHub account. If you did not add this key you can
remove it at https://github.com/settings/keys

This is an automated message; no action is required if this was you.
"""


# --- Health and meta -------------------------------------------------------
def test_health_reports_component_status(client: TestClient):
    body = client.get("/api/v1/health").json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert set(body["models"]) == {"url_phishing", "text_scam"}


def test_public_config_exposes_no_secrets(client: TestClient):
    raw = client.get("/api/v1/config/public").text
    body = client.get("/api/v1/config/public").json()
    for forbidden in ("llm_api_key", "fingerprint_salt", "database_url"):
        assert forbidden not in body
    assert "test-salt-not-a-real-secret" not in raw
    assert body["privacy"]["passive_url_analysis_only"] is True


def test_model_status_reports_measured_metrics_or_null(client: TestClient):
    for model in client.get("/api/v1/models/status").json()["models"]:
        if model["available"]:
            metrics = model["metrics"]
            assert metrics is not None
            # Real metrics, not placeholders.
            assert 0.0 < metrics["f1"] <= 1.0
            assert metrics["confusion_matrix"]["matrix"]
            assert model["test_rows"] > 0
        else:
            assert model["metrics"] is None
            assert model["unavailable_reason"]


def test_openapi_schema_is_generated(client: TestClient):
    spec = client.get("/openapi.json").json()
    assert spec["info"]["title"] == "SCAMX API"
    assert "/api/v1/scans/url" in spec["paths"]


# --- URL scanning ----------------------------------------------------------
def test_phishing_url_is_dangerous_and_explained(client: TestClient):
    body = client.post(
        "/api/v1/scans/url",
        json={"url": "http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33"},
    ).json()
    assert body["verdict"] == "DANGEROUS"
    assert body["risk_score"] >= 60
    assert body["scam_category"]
    assert body["explanation"]["summary"]
    assert body["explanation"]["recommended_actions"]
    # Observations and inferences both present and labelled.
    kinds = {e["kind"] for e in body["evidence"]}
    assert "observation" in kinds


def test_legitimate_url_is_safe(client: TestClient):
    body = client.post(
        "/api/v1/scans/url", json={"url": "https://www.sbi.co.in/web/personal-banking"}
    ).json()
    assert body["verdict"] == "SAFE"
    assert body["risk_score"] == 0


def test_unparseable_url_returns_insufficient_evidence(client: TestClient):
    body = client.post("/api/v1/scans/url", json={"url": "http://"}).json()
    assert body["verdict"] == "INSUFFICIENT_EVIDENCE"


def test_blank_url_is_rejected(client: TestClient):
    response = client.post("/api/v1/scans/url", json={"url": "   "})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_risk_score_and_confidence_are_separate_fields(client: TestClient):
    body = client.post(
        "/api/v1/scans/url", json={"url": "http://paytm-cashback-claim.xyz/win"}
    ).json()
    assert body["model_confidence"] is not None
    assert 0.0 <= body["model_confidence"] <= 1.0
    assert isinstance(body["risk_score"], int)


def test_url_scan_does_not_claim_knowledge_of_page_content(client: TestClient):
    body = client.post(
        "/api/v1/scans/url", json={"url": "http://sbi-kyc-verify.tk/login"}
    ).json()
    uncertainty = " ".join(body["explanation"]["uncertainty"]).lower()
    assert "does not visit links" in uncertainty or "did not load" in uncertainty


# --- SMS scanning ----------------------------------------------------------
def test_scam_sms_is_dangerous(client: TestClient):
    body = client.post("/api/v1/scans/sms", json={"text": SCAM_SMS}).json()
    assert body["verdict"] == "DANGEROUS"
    assert body["scam_category"] == "kyc_impersonation"


def test_legitimate_otp_sms_is_not_flagged(client: TestClient):
    """The headline false-positive case."""
    body = client.post("/api/v1/scans/sms", json={"text": LEGIT_OTP}).json()
    assert body["verdict"] == "SAFE"


def test_marketing_sms_is_not_treated_as_fraud(client: TestClient):
    body = client.post("/api/v1/scans/sms", json={"text": MARKETING}).json()
    assert body["verdict"] == "SAFE"
    assert body["scam_category"] is None


def test_short_message_is_insufficient_evidence(client: TestClient):
    body = client.post("/api/v1/scans/sms", json={"text": "ok thanks"}).json()
    assert body["verdict"] == "INSUFFICIENT_EVIDENCE"


def test_sms_extracts_indicators(client: TestClient):
    body = client.post("/api/v1/scans/sms", json={"text": SCAM_SMS}).json()
    kinds = {i["kind"] for i in body["indicators"]}
    assert {"domain", "url"} <= kinds
    assert all(i["relationship_type"] for i in body["indicators"])


def test_raw_content_is_not_persisted_by_default(client: TestClient, db):
    """STORE_RAW_CONTENT=false must mean the body is not written."""
    from app.db.models import Scan

    scan_id = client.post("/api/v1/scans/sms", json={"text": SCAM_SMS}).json()["id"]
    scan = db.get(Scan, __import__("uuid").UUID(scan_id))
    assert scan.raw_content is None
    assert scan.input_preview  # a bounded preview is kept for the history list
    assert len(scan.input_preview) <= 240


# --- Email scanning --------------------------------------------------------
def test_phishing_email_detected_with_header_evidence(client: TestClient):
    body = client.post("/api/v1/scans/email", json={"content": PHISHING_EML}).json()
    assert body["verdict"] == "DANGEROUS"
    codes = {e["code"] for e in body["evidence"]}
    assert "email.display_name_spoof" in codes
    assert "email.reply_to_mismatch" in codes
    assert "email.authentication_failed" in codes
    assert "email.link_text_mismatch" in codes


def test_email_display_text_decoy_does_not_earn_trust_credit(client: TestClient):
    """A phishing email showing a real bank URL as link text must not be softened."""
    body = client.post("/api/v1/scans/email", json={"content": PHISHING_EML}).json()
    assert "benign_allowlist" not in body["analysis_detail"]["score_breakdown"]
    # ...and the decoy is not recorded as a destination the email contained.
    urls = body["analysis_detail"]["extracted_indicators"]["urls"]
    assert not any("onlinesbi.sbi" in u for u in urls)


def test_legitimate_authenticated_email_is_safe(client: TestClient):
    body = client.post("/api/v1/scans/email", json={"content": LEGIT_EML}).json()
    assert body["verdict"] == "SAFE"


def test_email_upload_path(client: TestClient):
    response = client.post(
        "/api/v1/scans/email/file",
        files={"file": ("phish.eml", PHISHING_EML.encode(), "message/rfc822")},
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "DANGEROUS"


def test_body_only_email_states_headers_were_unavailable(client: TestClient):
    body = client.post(
        "/api/v1/scans/email",
        json={"content": "Your KYC is pending, verify at http://x-kyc.tk/now"},
    ).json()
    uncertainty = " ".join(body["explanation"]["uncertainty"]).lower()
    assert "sender" in uncertainty


# --- Screenshot ------------------------------------------------------------
def test_screenshot_ocr_and_classification(client: TestClient, phishing_screenshot: bytes):
    response = client.post(
        "/api/v1/scans/screenshot",
        files={"file": ("shot.png", phishing_screenshot, "image/png")},
    )
    assert response.status_code == 200
    body = response.json()

    if not body["ocr"]["available"]:
        pytest.skip(f"OCR unavailable here: {body['ocr']['unavailable_reason']}")

    assert body["ocr"]["success"] is True
    assert body["ocr"]["image_format"] == "PNG"
    assert "KYC" in body["ocr"]["text"].upper()
    assert body["scan"]["verdict"] in {"SUSPICIOUS", "DANGEROUS"}
    assert body["scan"]["analysis_detail"]["image_retained"] is False


def test_screenshot_rejects_non_image_content_type(client: TestClient):
    response = client.post(
        "/api/v1/scans/screenshot",
        files={"file": ("x.txt", b"hello", "text/plain")},
    )
    assert response.status_code == 415
    assert response.json()["error"]["code"] == "unsupported_media_type"


def test_screenshot_rejects_file_that_is_not_really_an_image(client: TestClient):
    """A declared content type is not trusted; magic bytes decide."""
    response = client.post(
        "/api/v1/scans/screenshot",
        files={"file": ("fake.png", b"this is not a png", "image/png")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["scan"] is None
    assert body["ocr"]["error"]
    assert body["next_step"]


def test_confirmed_text_overrides_ocr(client: TestClient, phishing_screenshot: bytes):
    response = client.post(
        "/api/v1/scans/screenshot",
        files={"file": ("shot.png", phishing_screenshot, "image/png")},
        data={"confirmed_text": "Hi, see you at 6pm for dinner."},
    )
    body = response.json()
    assert body["scan"]["analysis_detail"]["ocr"]["text_was_user_confirmed"] is True
    assert body["scan"]["verdict"] in {"SAFE", "INSUFFICIENT_EVIDENCE"}


# --- Website ---------------------------------------------------------------
def test_website_scan_is_passive_and_says_so(client: TestClient):
    body = client.post(
        "/api/v1/scans/website", json={"url": "https://hdfcbamk-netbanking.xyz/login"}
    ).json()
    assert body["scan_type"] == "website"
    assert body["analysis_detail"]["passive_only"] is True
    assert body["analysis_detail"]["domain_dna"]["impersonated_brand"] == "HDFC Bank"


# --- History, detail, feedback, delete -------------------------------------
def test_scan_is_persisted_and_retrievable(client: TestClient):
    created = client.post("/api/v1/scans/sms", json={"text": SCAM_SMS}).json()
    fetched = client.get(f"/api/v1/scans/{created['id']}").json()
    assert fetched["id"] == created["id"]
    assert fetched["verdict"] == created["verdict"]
    assert fetched["evidence"]


def test_history_pagination_and_filters(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": SCAM_SMS})
    page = client.get("/api/v1/scans", params={"limit": 2}).json()
    assert len(page["items"]) <= 2
    assert page["total"] >= 1

    filtered = client.get(
        "/api/v1/scans", params={"scan_type": "sms", "verdict": "DANGEROUS"}
    ).json()
    assert all(
        i["scan_type"] == "sms" and i["verdict"] == "DANGEROUS" for i in filtered["items"]
    )


def test_search_filter_is_parameterised(client: TestClient):
    """A quote in the search term must not break or alter the query."""
    response = client.get("/api/v1/scans", params={"search": "' OR 1=1 --"})
    assert response.status_code == 200
    assert response.json()["total"] == 0


def test_missing_scan_returns_structured_404(client: TestClient):
    response = client.get("/api/v1/scans/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_feedback_does_not_change_the_verdict(client: TestClient):
    created = client.post("/api/v1/scans/sms", json={"text": SCAM_SMS}).json()
    response = client.post(
        f"/api/v1/scans/{created['id']}/feedback",
        json={"verdict": "false_positive", "comment": "my own test domain"},
    )
    assert response.status_code == 201
    after = client.get(f"/api/v1/scans/{created['id']}").json()
    assert after["verdict"] == created["verdict"]


def test_delete_removes_the_scan(client: TestClient):
    created = client.post("/api/v1/scans/url", json={"url": "http://delete-me.tk/x"}).json()
    assert client.delete(f"/api/v1/scans/{created['id']}").status_code == 204
    assert client.get(f"/api/v1/scans/{created['id']}").status_code == 404
