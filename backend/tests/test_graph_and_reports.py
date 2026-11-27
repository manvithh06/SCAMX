"""Intelligence graph construction and community-report moderation."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.services.graph_service import RELATIONSHIP_LEGEND

CAMPAIGN_A = (
    "Dear Customer, your SBI KYC is pending. Account will be BLOCKED today. "
    "Update at http://sbi-kyc-verify.tk/update or call 1800 123 4567."
)
# Same template, different amount/date - must share a fingerprint with A.
CAMPAIGN_A_VARIANT = (
    "Dear Customer, your SBI KYC is pending. Account will be BLOCKED today. "
    "Update at http://sbi-kyc-verify.tk/update or call 1800 999 8888."
)


def test_graph_is_built_from_persisted_evidence(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    graph = client.get("/api/v1/intelligence/graph", params={"node_limit": 200}).json()

    assert graph["nodes"]
    assert graph["edges"]
    types = {n["type"] for n in graph["nodes"]}
    assert "scan" in types
    assert {"domain", "url"} & types


def test_every_edge_declares_a_relationship_and_an_explanation(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    graph = client.get("/api/v1/intelligence/graph").json()
    for edge in graph["edges"]:
        assert edge["relationship"] in RELATIONSHIP_LEGEND
        assert edge["evidence_note"], f"edge {edge['id']} has no explanation"


def test_graph_has_no_shared_ownership_relationship(client: TestClient):
    """Attribution is not supportable from this evidence, so no such edge exists."""
    legend = client.get("/api/v1/intelligence/graph").json()["relationship_legend"]
    joined = " ".join(legend).lower()
    assert "same_actor" not in joined
    assert "operated_by" not in joined
    assert "shares_fingerprint" in legend
    assert "says nothing about who sent them" in legend["shares_fingerprint"]


def test_brand_edge_states_it_is_string_similarity_not_attribution(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    graph = client.get("/api/v1/intelligence/graph").json()
    brand_edges = [e for e in graph["edges"] if e["relationship"] == "resembles_brand"]
    assert brand_edges
    assert any(
        "not a statement about who operates it" in (e["evidence_note"] or "")
        or "appears to impersonate" in (e["evidence_note"] or "")
        for e in brand_edges
    )


def test_template_variants_link_through_a_shared_fingerprint(client: TestClient):
    """The campaign-detection feature, verified end to end."""
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A_VARIANT})
    graph = client.get("/api/v1/intelligence/graph", params={"node_limit": 500}).json()

    fingerprints = [n for n in graph["nodes"] if n["type"] == "fingerprint"]
    shared = [f for f in fingerprints if f["occurrence_count"] >= 2]
    assert shared, "two variants of one template should share a fingerprint node"


def test_graph_filters_by_indicator_kind(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    graph = client.get("/api/v1/intelligence/graph", params={"kind": "domain"}).json()
    non_scan = {n["type"] for n in graph["nodes"] if n["type"] != "scan"}
    assert non_scan <= {"domain"}


def test_indicator_detail_lists_referencing_scans(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    body = client.get("/api/v1/intelligence/indicators/domain/sbi-kyc-verify.tk").json()
    assert body["indicator"]["value"] == "sbi-kyc-verify.tk"
    assert body["scans"]
    assert all(s["relationship_type"] for s in body["scans"])


def test_unknown_indicator_returns_404(client: TestClient):
    response = client.get("/api/v1/intelligence/indicators/domain/never-seen-at-all.test")
    assert response.status_code == 404


# --- Community reports -----------------------------------------------------
def test_report_is_created_as_pending_with_a_disclaimer(client: TestClient):
    body = client.post(
        "/api/v1/reports",
        json={
            "indicator_kind": "domain",
            "indicator_value": "reported-example-one.tk",
            "category": "kyc_impersonation",
        },
    ).json()
    assert body["status"] == "pending"
    assert "do not establish" in body["disclaimer"]


def test_duplicate_reports_are_grouped_not_duplicated(client: TestClient):
    payload = {"indicator_kind": "domain", "indicator_value": "dedupe-example.tk"}
    first = client.post("/api/v1/reports", json=payload).json()
    second = client.post(
        "/api/v1/reports",
        json={"indicator_kind": "domain", "indicator_value": "https://DEDUPE-EXAMPLE.TK/path"},
    ).json()
    assert second["id"] == first["id"]
    assert second["report_count"] == first["report_count"] + 1


def test_report_does_not_affect_a_scan_verdict(client: TestClient):
    """An unverified report must never make a domain look malicious."""
    url = "http://community-reported-only.example/"
    before = client.post("/api/v1/scans/url", json={"url": url}).json()
    for _ in range(3):
        client.post(
            "/api/v1/reports",
            json={"indicator_kind": "domain", "indicator_value": "community-reported-only.example"},
        )
    after = client.post("/api/v1/scans/url", json={"url": url}).json()
    assert after["verdict"] == before["verdict"]
    assert after["risk_score"] == before["risk_score"]


def test_unparseable_report_indicator_is_rejected(client: TestClient):
    response = client.post(
        "/api/v1/reports", json={"indicator_kind": "domain", "indicator_value": "not a domain"}
    )
    assert response.status_code == 422


# --- Analytics -------------------------------------------------------------
def test_analytics_aggregates_only_local_scans(client: TestClient):
    client.post("/api/v1/scans/sms", json={"text": CAMPAIGN_A})
    body = client.get("/api/v1/analytics/overview").json()
    assert body["total_scans"] >= 1
    assert "this deployment" in body["data_scope"]
    assert "does not display global" in body["data_scope"]


def test_demo_scans_are_excluded_from_totals(client: TestClient):
    before = client.get("/api/v1/analytics/overview").json()
    client.post("/api/v1/scans/url", json={"url": "http://demo-only.tk/x", "is_demo": True})
    after = client.get("/api/v1/analytics/overview").json()
    assert after["total_scans"] == before["total_scans"]
    assert after["demo_scans_excluded"] == before["demo_scans_excluded"] + 1
