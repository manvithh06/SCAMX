"""Investigation timeline: every event is a stored row, in time order."""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings


def _url_scan(client: TestClient, url: str) -> dict:
    res = client.post("/api/v1/scans/url", json={"url": url})
    assert res.status_code == 200, res.text
    return res.json()


def _timeline(client: TestClient, scan_id: str) -> list[dict]:
    res = client.get(f"/api/v1/scans/{scan_id}/timeline")
    assert res.status_code == 200, res.text
    return res.json()["events"]


def _types(events: list[dict]) -> list[str]:
    return [e["type"] for e in events]


def test_a_lone_scan_has_only_its_own_analysis(client: TestClient):
    scan = _url_scan(client, "http://timeline-lonely-demo.co.in/x")
    events = _timeline(client, scan["id"])
    assert _types(events) == ["scan_analysed"]
    assert events[0]["is_current_scan"] is True
    assert events[0]["verdict"] == scan["verdict"]


def test_shared_domain_links_earlier_and_later_scans(client: TestClient):
    first = _url_scan(client, "http://timeline-shared-demo.co.in/one")
    second = _url_scan(client, "http://timeline-shared-demo.co.in/two")
    third = _url_scan(client, "http://timeline-shared-demo.co.in/three")

    middle = _timeline(client, second["id"])
    before = [e for e in middle if e["type"] == "indicator_seen_before"]
    after = [e for e in middle if e["type"] == "indicator_seen_after"]
    assert [e["indicator_value"] for e in before] == ["timeline-shared-demo.co.in"]
    assert before[0]["related_scan_id"] == first["id"]
    assert "1 scan referenced it before" in before[0]["detail"]
    assert after[0]["related_scan_id"] == third["id"]

    # Strictly chronological, with this scan between the two.
    stamps = [e["at"] for e in middle]
    assert stamps == sorted(stamps)
    assert _types(middle).index("indicator_seen_before") < _types(middle).index(
        "scan_analysed"
    ) < _types(middle).index("indicator_seen_after")


def test_reused_message_template_is_surfaced(client: TestClient):
    texts = [
        "Dear customer your electricity will be disconnected tonight at 9.30 pm. "
        f"Call officer {n} immediately to avoid disconnection."
        for n in ("9876500011", "9876500022")
    ]
    first = client.post("/api/v1/scans/sms", json={"text": texts[0]}).json()
    second = client.post("/api/v1/scans/sms", json={"text": texts[1]}).json()

    events = _timeline(client, second["id"])
    template = [
        e for e in events if e["type"] == "indicator_seen_before" and e["indicator_kind"] == "fingerprint"
    ]
    assert len(template) == 1
    assert template[0]["title"] == "Message template first seen by this deployment"
    assert template[0]["related_scan_id"] == first["id"]


def test_shared_brand_alone_is_not_a_timeline_event(client: TestClient):
    """Brand nodes are shared by unrelated scans; 'first seen' on them is noise."""
    _url_scan(client, "http://sbi-timeline-alpha.co.in/login")
    other = _url_scan(client, "http://sbi-timeline-beta.co.in/login")
    kinds = {e["indicator_kind"] for e in _timeline(client, other["id"])}
    assert "brand" not in kinds and "scam_category" not in kinds


def test_reports_and_moderation_appear(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(get_settings(), "moderation_token", "tl-token")
    scan = _url_scan(client, "http://timeline-reported-demo.co.in/pay")
    report = client.post(
        "/api/v1/reports",
        json={"indicator_kind": "domain", "indicator_value": "timeline-reported-demo.co.in"},
    ).json()
    client.patch(
        f"/api/v1/reports/{report['id']}",
        json={"status": "verified"},
        headers={"X-Moderation-Token": "tl-token"},
    )

    events = _timeline(client, scan["id"])
    assert "report_filed" in _types(events)
    moderated = [e for e in events if e["type"] == "report_moderated"]
    assert moderated and moderated[0]["title"] == "Report verified by an operator"
    assert _types(events).index("report_filed") < _types(events).index("report_moderated")


def test_feedback_appears_after_the_scan(client: TestClient):
    scan = _url_scan(client, "http://timeline-feedback-demo.co.in/x")
    client.post(f"/api/v1/scans/{scan['id']}/feedback", json={"verdict": "false_positive"})
    events = _timeline(client, scan["id"])
    assert _types(events)[-1] == "feedback"
    assert "wrongly flagged" in events[-1]["title"]


def test_untrusted_values_stay_out_of_titles_and_details(client: TestClient):
    marker = "timeline-xss-demo.co.in"
    _url_scan(client, f"http://{marker}/a")
    scan = _url_scan(client, f"http://{marker}/b?q=<script>")
    for event in _timeline(client, scan["id"]):
        assert marker not in event["title"] and marker not in (event["detail"] or "")
        assert "<script>" not in event["title"] and "<script>" not in (event["detail"] or "")


def test_unknown_scan_is_404(client: TestClient):
    assert client.get(f"/api/v1/scans/{uuid.uuid4()}/timeline").status_code == 404
