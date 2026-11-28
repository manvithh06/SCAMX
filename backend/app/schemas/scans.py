"""Request and response schemas for the scan endpoints."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.core.config import get_settings

_MAX_TEXT = get_settings().max_text_length


# --------------------------------------------------------------------------
# Requests
# --------------------------------------------------------------------------
class UrlScanRequest(BaseModel):
    url: str = Field(
        min_length=3,
        max_length=2048,
        description="The URL to analyse. A missing scheme is assumed to be http://.",
        examples=["http://sbi-kyc-verify.tk/account/update"],
    )
    is_demo: bool = Field(
        default=False,
        description=(
            "Marks the scan as demo data so the UI can label it. Demo scans are "
            "excluded from analytics totals."
        ),
    )

    @field_validator("url")
    @classmethod
    def _strip(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("url must not be blank")
        if any(ch in cleaned for ch in ("\n", "\r", "\t")):
            raise ValueError("url must not contain line breaks")
        return cleaned


class TextScanRequest(BaseModel):
    text: str = Field(
        min_length=1,
        max_length=_MAX_TEXT,
        description="The message body to analyse.",
    )
    is_demo: bool = False

    @field_validator("text")
    @classmethod
    def _strip(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("text must not be blank")
        return cleaned


class EmailScanRequest(BaseModel):
    """Pasted email. Full RFC 822 source gives header analysis too."""

    content: str = Field(min_length=1, max_length=_MAX_TEXT * 10)
    is_demo: bool = False

    @field_validator("content")
    @classmethod
    def _strip(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("content must not be blank")
        return v


class ScreenshotTextConfirmRequest(BaseModel):
    """Classify text the user reviewed after OCR."""

    text: str = Field(min_length=1, max_length=_MAX_TEXT)
    is_demo: bool = False


class FeedbackRequest(BaseModel):
    verdict: Literal["correct", "false_positive", "false_negative"]
    comment: str | None = Field(default=None, max_length=2000)


# --------------------------------------------------------------------------
# Responses
# --------------------------------------------------------------------------
class EvidenceOut(BaseModel):
    code: str
    label: str
    detail: str | None = None
    kind: Literal["observation", "inference"]
    source: Literal["parser", "heuristic", "ml_model", "ocr", "community"]
    severity: Literal["info", "low", "medium", "high"]
    weight: float = Field(
        description="Signed contribution to the risk score. Negative argues for safety."
    )


class AiAnalysisOut(BaseModel):
    """A model's written analysis. Advisory: never changes verdict or score."""

    headline: str
    assessment: str
    tactics: list[str] = []
    red_flags: list[str] = []
    reassuring_signs: list[str] = []
    what_to_do: list[str] = []
    could_not_check: list[str] = []
    agrees_with_verdict: bool = True
    disagreement_note: str | None = None
    local_language: str | None = None
    local_language_summary: str | None = None
    provider: str
    model: str
    generated_at: str
    version: str


class AiAnalysisResponse(BaseModel):
    available: bool
    cached: bool = False
    analysis: AiAnalysisOut | None = None
    # User-facing reason when `available` is false.
    reason: str | None = None
    provider: str | None = None
    model: str | None = None


class ExplanationOut(BaseModel):
    summary: str
    suspicious_indicators: list[str] = []
    supporting_evidence: list[str] = []
    risk_factors: list[str] = []
    benign_factors: list[str] = []
    uncertainty: list[str] = []
    recommended_actions: list[str] = []
    possible_scam_category: str | None = None
    generated_by: str
    explainer_version: str
    ai_analysis: AiAnalysisOut | None = None


class ScanSummary(BaseModel):
    """Compact row for history tables and lists."""

    id: uuid.UUID
    created_at: datetime
    scan_type: Literal["url", "sms", "email", "screenshot", "website"]
    verdict: Literal["SAFE", "SUSPICIOUS", "DANGEROUS", "INSUFFICIENT_EVIDENCE"]
    risk_score: int
    model_confidence: float | None = None
    heuristic_only: bool
    scam_category: str | None = None
    input_preview: str | None = Field(
        default=None,
        description=(
            "Untrusted excerpt of the submitted content, max 240 chars. Render as "
            "plain text only - never as HTML."
        ),
    )
    is_demo: bool
    duration_ms: int


class ScanDetail(ScanSummary):
    """Full investigation report."""

    model_name: str | None = None
    model_version: str | None = None
    engine_version: str
    evidence: list[EvidenceOut] = []
    explanation: ExplanationOut | None = None
    analysis_detail: dict | None = Field(
        default=None,
        description="Raw parser/feature output for the technical panel.",
    )
    indicators: list["IndicatorRef"] = []


class IndicatorRef(BaseModel):
    id: uuid.UUID
    kind: str
    value: str
    display_value: str | None = None
    relationship_type: str
    evidence_note: str | None = None
    occurrence_count: int
    worst_verdict: str | None = None


class OcrOut(BaseModel):
    available: bool
    success: bool
    text: str
    mean_confidence: float | None = None
    word_count: int
    # Tesseract language models used, e.g. ["hin", "eng"].
    languages: list[str] = []
    image_format: str | None = None
    width: int | None = None
    height: int | None = None
    error: str | None = None
    unavailable_reason: str | None = None
    notes: list[str] = []


class ScreenshotScanResponse(BaseModel):
    """OCR always returns; the scan is present only when text was found."""

    ocr: OcrOut
    scan: ScanDetail | None = None
    # Guidance for the client when `scan` is null.
    next_step: str | None = None


class TimelineEventOut(BaseModel):
    at: datetime
    type: Literal[
        "indicator_seen_before",
        "report_filed",
        "report_moderated",
        "scan_analysed",
        "feedback",
        "indicator_seen_after",
    ]
    title: str
    detail: str | None = None
    indicator_kind: str | None = None
    indicator_value: str | None = Field(
        default=None,
        description="UNTRUSTED: derived from submitted content. Render as text only.",
    )
    related_scan_id: uuid.UUID | None = None
    related_is_demo: bool | None = None
    verdict: str | None = None
    is_current_scan: bool = False


class TimelineResponse(BaseModel):
    scan_id: uuid.UUID
    events: list[TimelineEventOut]
    note: str


ScanDetail.model_rebuild()
