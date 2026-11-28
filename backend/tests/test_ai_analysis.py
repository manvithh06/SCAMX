"""AI analyst: configuration, grounding, caching and failure handling.

The provider is mocked - these tests never make a network call.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.services import ai_analysis

SCAM_URL = "http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33"
HINDI_SCAM = (
    "प्रिय ग्राहक, आपका SBI केवाईसी अपडेट लंबित है। आपका खाता आज ही ब्लॉक हो जाएगा। "
    "तुरंत इस लिंक पर क्लिक करें: http://sbi-kyc-verify.tk/update"
)

GOOD_ANSWER = {
    "headline": "A fake State Bank of India link on a free .tk domain.",
    "assessment": (
        "The address borrows the SBI name but is registered as sbi-kyc-verify.tk, "
        "which is not a bank domain. It pushes a KYC update, a common pretext for "
        "collecting banking credentials."
    ),
    "tactics": ["Authority impersonation", "Fear of account closure"],
    "red_flags": ["Bank name inside an unrelated domain"],
    "reassuring_signs": [],
    "what_to_do": ["Do not open the link", "Report it at cybercrime.gov.in or call 1930"],
    "could_not_check": ["What the page contains, because SCAMX never opens links"],
    "agrees_with_verdict": True,
    "disagreement_note": None,
    "local_language_summary": None,
}


@pytest.fixture
def gemini(monkeypatch: pytest.MonkeyPatch):
    """Configure Gemini on the cached settings object for one test."""
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "gemini")
    monkeypatch.setattr(settings, "llm_api_key", "test-key-not-real")
    monkeypatch.setattr(settings, "llm_model", "")
    return settings


def _mock_provider(monkeypatch: pytest.MonkeyPatch, answer: dict | str, calls: list | None = None):
    async def fake(client, settings, user):  # noqa: ANN001, ARG001
        if calls is not None:
            calls.append(user)
        return answer if isinstance(answer, str) else json.dumps(answer, ensure_ascii=False)

    monkeypatch.setattr(ai_analysis, "_call_openai_compatible", fake)


def _scan(client: TestClient, url: str = SCAM_URL) -> dict:
    return client.post("/api/v1/scans/url", json={"url": url}).json()


# --- configuration ------------------------------------------------------------
def test_not_configured_reports_why(client: TestClient):
    scan = _scan(client)
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["available"] is False
    assert "LLM_API_KEY" in body["reason"]


def test_gemini_defaults_to_a_gemini_model():
    settings = Settings(llm_provider="gemini", llm_api_key="k", llm_model="")
    assert settings.resolved_llm_model == "gemini-3.8-flash"
    assert settings.resolved_llm_base_url.startswith("https://generativelanguage.googleapis.com")
    assert settings.llm_configured


def test_a_model_name_from_another_provider_is_ignored():
    # The example .env used to ship a Claude model name.
    settings = Settings(llm_provider="gemini", llm_api_key="k", llm_model="claude-sonnet-5")
    assert settings.resolved_llm_model == "gemini-3.8-flash"


def test_openai_requires_an_explicit_model():
    assert not Settings(llm_provider="openai", llm_api_key="k", llm_model="").llm_configured


def test_public_config_names_the_provider(client: TestClient, gemini):  # noqa: ARG001
    config = client.get("/api/v1/config/public").json()
    assert config["ai_provider"] == "gemini"
    assert config["ai_model"] == "gemini-3.8-flash"


# --- generation ---------------------------------------------------------------
def test_analysis_is_generated_cached_and_never_changes_the_verdict(
    client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch  # noqa: ARG001
):
    calls: list[str] = []
    _mock_provider(monkeypatch, GOOD_ANSWER, calls)
    scan = _scan(client)

    first = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert first["available"] is True and first["cached"] is False
    assert first["analysis"]["model"] == "gemini-3.8-flash"
    assert "Authority impersonation" in first["analysis"]["tactics"]

    second = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert second["cached"] is True
    assert len(calls) == 1

    detail = client.get(f"/api/v1/scans/{scan['id']}").json()
    assert detail["explanation"]["ai_analysis"]["headline"] == GOOD_ANSWER["headline"]
    assert detail["verdict"] == scan["verdict"]
    assert detail["risk_score"] == scan["risk_score"]


def test_refresh_regenerates(client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch):  # noqa: ARG001
    calls: list[str] = []
    _mock_provider(monkeypatch, GOOD_ANSWER, calls)
    scan = _scan(client)
    client.post(f"/api/v1/scans/{scan['id']}/ai-analysis")
    client.post(f"/api/v1/scans/{scan['id']}/ai-analysis?refresh=true")
    assert len(calls) == 2


def test_prompt_carries_evidence_and_fences_the_excerpt(
    client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch  # noqa: ARG001
):
    calls: list[str] = []
    _mock_provider(monkeypatch, GOOD_ANSWER, calls)
    scan = _scan(client)
    client.post(f"/api/v1/scans/{scan['id']}/ai-analysis")
    user = calls[0]
    assert "domain.brand_token_mismatch" in user
    assert "<untrusted_excerpt>" in user and "</untrusted_excerpt>" in user
    assert user.index("sbi-kyc-verify.tk", user.index("<untrusted_excerpt>"))


def test_answer_claiming_a_whois_lookup_is_discarded(
    client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch  # noqa: ARG001
):
    bad = {**GOOD_ANSWER, "assessment": "WHOIS shows the domain was registered on 2 May, so it is new."}
    _mock_provider(monkeypatch, bad)
    scan = _scan(client)
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["available"] is False
    assert "never performs" in body["reason"]
    # Nothing was cached.
    detail = client.get(f"/api/v1/scans/{scan['id']}").json()
    assert detail["explanation"].get("ai_analysis") is None


def test_non_json_answer_is_reported(client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch):  # noqa: ARG001
    _mock_provider(monkeypatch, "Sorry, I can't help with that.")
    scan = _scan(client)
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["available"] is False
    assert "JSON" in body["reason"]


def test_fenced_json_is_accepted(client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch):  # noqa: ARG001
    _mock_provider(monkeypatch, "```json\n" + json.dumps(GOOD_ANSWER) + "\n```")
    scan = _scan(client)
    assert client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()["available"] is True


def test_disagreement_is_kept_as_a_second_opinion(
    client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch  # noqa: ARG001
):
    answer = {**GOOD_ANSWER, "agrees_with_verdict": False,
              "disagreement_note": "The rules may be over-weighting the TLD."}
    _mock_provider(monkeypatch, answer)
    scan = _scan(client)
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["analysis"]["agrees_with_verdict"] is False
    detail = client.get(f"/api/v1/scans/{scan['id']}").json()
    assert detail["verdict"] == scan["verdict"]


def test_hindi_scan_gets_a_hindi_summary(client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch):  # noqa: ARG001
    answer = {**GOOD_ANSWER, "local_language_summary": "यह एक नकली बैंक संदेश है। लिंक न खोलें।"}
    _mock_provider(monkeypatch, answer)
    scan = client.post("/api/v1/scans/sms", json={"text": HINDI_SCAM}).json()
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["analysis"]["local_language"] == "hi"
    assert "नकली" in body["analysis"]["local_language_summary"]


def test_local_summary_is_dropped_for_english_input(
    client: TestClient, gemini, monkeypatch: pytest.MonkeyPatch  # noqa: ARG001
):
    _mock_provider(monkeypatch, {**GOOD_ANSWER, "local_language_summary": "anything"})
    scan = _scan(client)
    body = client.post(f"/api/v1/scans/{scan['id']}/ai-analysis").json()
    assert body["analysis"]["local_language_summary"] is None


def test_unknown_scan_is_404(client: TestClient):
    response = client.post("/api/v1/scans/00000000-0000-0000-0000-000000000000/ai-analysis")
    assert response.status_code == 404


# --- the shouting rule ------------------------------------------------------
def test_shouting_rule_ignores_ordinary_lowercase_words():
    from app.analyzers.text_analysis import analyze_text

    codes = {s.code for s in analyze_text("please update your account details before friday").signals}
    assert "text.shouting_formatting" not in codes


def test_shouting_rule_fires_on_real_capitals():
    from app.analyzers.text_analysis import analyze_text

    codes = {s.code for s in analyze_text("URGENT NOTICE: your ACCOUNT is BLOCKED").signals}
    assert "text.shouting_formatting" in codes
