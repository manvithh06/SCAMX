"""Schemas for the intelligence graph, analytics, reports and config."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class GraphNode(BaseModel):
    id: str = Field(description="Stable node id, prefixed by type (e.g. 'domain:evil.tk').")
    type: Literal[
        "scan", "domain", "url", "email_address", "phone_number", "scam_category",
        "brand", "fingerprint",
    ]
    label: str
    # Styling hint only - never proof of maliciousness.
    risk_hint: str | None = None
    occurrence_count: int = 1
    scan_id: uuid.UUID | None = None
    detail: dict = {}


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship: Literal[
        "contains_url", "references_domain", "mentions_phone", "mentions_email",
        "resembles_brand", "shares_fingerprint", "reported_in", "classified_as",
    ]
    evidence_note: str | None = Field(
        default=None, description="Why this edge exists, in plain language."
    )
    confidence: float | None = None


class GraphResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated: bool = Field(
        description="True when the result hit the node limit and more data exists."
    )
    node_limit: int
    # Explicit so the UI can label illustrative data as such.
    includes_demo_data: bool
    relationship_legend: dict[str, str]


class VerdictCount(BaseModel):
    verdict: str
    count: int


class TypeCount(BaseModel):
    scan_type: str
    count: int


class CategoryCount(BaseModel):
    category: str
    label: str | None = None
    count: int


class DailyCount(BaseModel):
    date: str
    total: int
    dangerous: int
    suspicious: int
    safe: int
    insufficient: int


class AnalyticsOverview(BaseModel):
    total_scans: int
    demo_scans_excluded: int
    verdict_distribution: list[VerdictCount]
    type_distribution: list[TypeCount]
    top_categories: list[CategoryCount]
    daily: list[DailyCount]
    mean_risk_score: float | None = None
    median_duration_ms: int | None = None
    distinct_indicators: int
    community_reports_pending: int
    # Honest framing for the dashboard.
    data_scope: str


class ReportCreateRequest(BaseModel):
    indicator_kind: Literal["domain", "url", "email_address", "phone_number"]
    indicator_value: str = Field(min_length=3, max_length=512)
    category: str | None = Field(default=None, max_length=60)
    context: str | None = Field(default=None, max_length=2000)


class ReportOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    indicator_kind: str
    indicator_value: str
    category: str | None = None
    context: str | None = None
    status: Literal["pending", "verified", "rejected", "duplicate"]
    report_count: int
    duplicate_of_id: uuid.UUID | None = None
    moderated_at: datetime | None = None
    moderation_note: str | None = None
    # Restated on every response, worded for the report's status, so no client
    # can mistake a report for a verdict.
    disclaimer: str


class ReportModerateRequest(BaseModel):
    # DUPLICATE is assigned by deduplication, never by hand.
    status: Literal["pending", "verified", "rejected"]
    note: str | None = Field(default=None, max_length=1000)


class ModelStatus(BaseModel):
    kind: str
    available: bool
    unavailable_reason: str | None = None
    name: str | None = None
    version: str | None = None
    algorithm: str | None = None
    trained_at: str | None = None
    predicts: str | None = None
    dataset_description: str | None = None
    training_rows: int | None = None
    test_rows: int | None = None
    split_strategy: str | None = None
    decision_threshold: float | None = None
    metrics: dict | None = Field(
        default=None,
        description="Measured on held-out test data by the training script. Null if untrained.",
    )
    feature_importance: list[dict] | None = None
    top_terms: dict | None = None
    limitations: list[str] = []


class ModelStatusResponse(BaseModel):
    models: list[ModelStatus]
    any_available: bool
    note: str


class ModelVersionOut(BaseModel):
    kind: str
    name: str
    version: str
    algorithm: str
    trained_at: datetime
    artifact_path: str
    artifact_present: bool = Field(
        description="False when the artifact file has since been removed; the row is kept as history."
    )
    dataset_description: str | None = None
    training_rows: int | None = None
    test_rows: int | None = None
    metrics: dict | None = Field(
        default=None,
        description="Copied verbatim from the training run's held-out test split.",
    )
    is_active: bool = Field(description="True only for the version currently serving.")


class ModelHistoryResponse(BaseModel):
    versions: list[ModelVersionOut]
    note: str


class PublicConfig(BaseModel):
    """Non-secret configuration the frontend needs. Never includes keys."""

    app_name: str
    version: str
    environment: str
    risk_bands: dict[str, str]
    engine_version: str
    scan_types: list[str]
    scam_categories: list[dict]
    limits: dict[str, int]
    capabilities: dict[str, bool]
    privacy: dict[str, object]
    # True only when both a provider and a key are set; the key itself is never sent.
    llm_explanations_enabled: bool
    # Which provider/model powers the AI analyst panel, when configured.
    ai_provider: str | None = None
    ai_model: str | None = None
    ocr_available: bool
    ocr_unavailable_reason: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    environment: str
    database: str
    models: dict[str, bool]
    ocr: bool
    checks: dict[str, str]
