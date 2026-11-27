"""ORM table definitions.

Privacy posture: `scans.raw_content` is only populated when
``STORE_RAW_CONTENT=true``. By default a scan stores derived evidence, extracted
indicators and a salted fingerprint — enough to build the intelligence graph and
show a report, without retaining the user's message body.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import GUID, Base, UTCDateTime, new_uuid, utcnow
from app.db.models.enums import (
    EvidenceKind,
    EvidenceSource,
    FeedbackVerdict,
    IndicatorKind,
    ModelKind,
    RelationshipType,
    ReportStatus,
    ScanType,
    Severity,
    Verdict,
)


class Scan(Base):
    """One analysis run over one submitted artifact."""

    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, nullable=False, index=True
    )

    scan_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)

    # Salted SHA-256 of normalised input. Lets us group repeat submissions and
    # link scams that share a message template, without storing the text.
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Short, length-capped excerpt for display in history. Always treated as
    # untrusted text by the frontend (rendered as text, never as markup).
    input_preview: Mapped[str | None] = mapped_column(String(280), nullable=True)
    # Full submitted content. NULL unless STORE_RAW_CONTENT is enabled.
    raw_content: Mapped[str | None] = mapped_column(Text, nullable=True)

    # --- Risk engine output ---
    verdict: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # 0-100 composite, meaningful only alongside the documented algorithm.
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Separate from risk_score: the classifier's own probability, when a model ran.
    model_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # True when no model was available and only heuristics were applied.
    heuristic_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    model_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    engine_version: Mapped[str] = mapped_column(String(40), nullable=False, default="0")

    scam_category: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    # Structured explanation (summary, indicators, limitations, recommended action).
    explanation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Raw feature/parser output, for the investigation report's technical panel.
    analysis_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Marks rows created by the demo seeder so the UI can label them clearly.
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)

    evidence: Mapped[list["ScanEvidence"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="selectin"
    )
    indicator_links: Mapped[list["ScanIndicator"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="selectin"
    )
    feedback: Mapped[list["ScanFeedback"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_scans_type_created", "scan_type", "created_at"),
        Index("ix_scans_verdict_created", "verdict", "created_at"),
    )


class ScanEvidence(Base):
    """A single named signal that contributed to (or argued against) a verdict."""

    __tablename__ = "scan_evidence"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Stable machine code, e.g. "url.ip_host", "text.urgency_language".
    code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    kind: Mapped[str] = mapped_column(String(20), nullable=False, default=EvidenceKind.OBSERVATION)
    source: Mapped[str] = mapped_column(String(20), nullable=False, default=EvidenceSource.HEURISTIC)
    severity: Mapped[str] = mapped_column(String(10), nullable=False, default=Severity.INFO)

    # Signed contribution to the risk score. Negative = benign/exculpatory.
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    scan: Mapped[Scan] = relationship(back_populates="evidence")


class ExtractedIndicator(Base):
    """A deduplicated atom of intelligence (domain, phone, brand, ...).

    One row per distinct (kind, value); `occurrence_count` tracks how many scans
    referenced it. This is what makes the graph meaningful across scans.
    """

    __tablename__ = "extracted_indicators"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    # Normalised form used for identity (lowercased host, E.164-ish phone, ...).
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    # Human-facing form, when it differs from `value` (e.g. original casing).
    display_value: Mapped[str | None] = mapped_column(String(512), nullable=True)

    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, nullable=False, index=True
    )
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Highest verdict ever assigned to a scan referencing this indicator.
    # A *hint* for graph styling, never proof of maliciousness on its own.
    worst_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)

    scan_links: Mapped[list["ScanIndicator"]] = relationship(
        back_populates="indicator", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("kind", "value", name="uq_indicator_kind_value"),
        Index("ix_indicator_kind_lastseen", "kind", "last_seen"),
    )


class ScanIndicator(Base):
    """Evidence-typed edge between a scan and an indicator it yielded.

    Normalises the many-to-many between `scans` and `extracted_indicators` and
    records *how* the indicator was obtained (`relationship`).
    """

    __tablename__ = "scan_indicators"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        GUID,
        ForeignKey("extracted_indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relationship_type: Mapped[str] = mapped_column(String(32), nullable=False)
    # Short note explaining the edge, shown as a graph tooltip.
    evidence_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="indicator_links")
    indicator: Mapped[ExtractedIndicator] = relationship(back_populates="scan_links")

    __table_args__ = (
        UniqueConstraint(
            "scan_id", "indicator_id", "relationship_type", name="uq_scan_indicator_rel"
        ),
    )


class IndicatorRelationship(Base):
    """Evidence-typed edge between two indicators.

    Used for facts like "this domain resembles this brand" or "these two
    messages share a template fingerprint". Deliberately does *not* encode any
    claim of shared attacker ownership.
    """

    __tablename__ = "indicator_relationships"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    source_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("extracted_indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("extracted_indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    relationship_type: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # Similarity / strength where applicable (e.g. 0.92 brand similarity).
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Provenance: the scan that first established this relationship.
    origin_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)

    source: Mapped[ExtractedIndicator] = relationship(foreign_keys=[source_id])
    target: Mapped[ExtractedIndicator] = relationship(foreign_keys=[target_id])

    __table_args__ = (
        UniqueConstraint(
            "source_id", "target_id", "relationship_type", name="uq_indicator_relationship"
        ),
    )


class CommunityReport(Base):
    """A user-submitted suspicion. Never authoritative until moderated."""

    __tablename__ = "community_reports"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, nullable=False, index=True
    )

    indicator_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    # Normalised value used for dedupe grouping.
    indicator_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    category: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    context: Mapped[str | None] = mapped_column(Text, nullable=True)

    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ReportStatus.PENDING, index=True
    )
    # Points at the first report of an identical indicator.
    duplicate_of_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("community_reports.id", ondelete="SET NULL"), nullable=True
    )
    report_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Coarse abuse control. Hashed, never the raw address.
    reporter_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    moderation_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # When an operator last changed `status`. NULL means never moderated.
    moderated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    linked_indicator_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("extracted_indicators.id", ondelete="SET NULL"), nullable=True
    )


class ModelVersion(Base):
    """History of trained artifacts and their *measured* evaluation metrics.

    Rows are mirrored at startup from the metadata sidecars the training
    scripts write (see services/model_version_service.py); metrics are copied
    verbatim from held-out test data. Rows outlive their artifact files, so the
    table is a history of every version this deployment has seen.
    """

    __tablename__ = "model_versions"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(80), nullable=False)

    trained_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(400), nullable=False)
    # Provenance of the training data, so claims stay auditable.
    dataset_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    training_rows: Mapped[int | None] = mapped_column(Integer, nullable=True)
    test_rows: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # {"precision":..., "recall":..., "f1":..., "roc_auc":..., "confusion_matrix":[[..]]}
    metrics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    __table_args__ = (UniqueConstraint("kind", "version", name="uq_model_kind_version"),)


class ScanFeedback(Base):
    """User correction on a verdict — the input to future error analysis."""

    __tablename__ = "scan_feedback"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=new_uuid)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="feedback")


__all__ = [
    "Scan",
    "ScanEvidence",
    "ExtractedIndicator",
    "ScanIndicator",
    "IndicatorRelationship",
    "CommunityReport",
    "ModelVersion",
    "ScanFeedback",
]
