"""Shared vocabularies used by both the ORM and the API schemas.

These are plain `str` enums (not database ENUM types) so that adding a value
never requires a migration — important for scam categories, which grow.
"""
from __future__ import annotations

from enum import StrEnum


class ScanType(StrEnum):
    URL = "url"
    SMS = "sms"
    EMAIL = "email"
    SCREENSHOT = "screenshot"
    WEBSITE = "website"


class Verdict(StrEnum):
    """Overall risk classification produced by the risk engine."""

    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    DANGEROUS = "DANGEROUS"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class EvidenceKind(StrEnum):
    """Whether a piece of evidence is a directly observed fact or an inference.

    This distinction is load-bearing: the UI and the explainer must never
    present an inference as an observation.
    """

    OBSERVATION = "observation"
    INFERENCE = "inference"


class EvidenceSource(StrEnum):
    PARSER = "parser"
    HEURISTIC = "heuristic"
    ML_MODEL = "ml_model"
    OCR = "ocr"
    COMMUNITY = "community"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class IndicatorKind(StrEnum):
    DOMAIN = "domain"
    URL = "url"
    EMAIL_ADDRESS = "email_address"
    PHONE_NUMBER = "phone_number"
    SCAM_CATEGORY = "scam_category"
    BRAND = "brand"
    FINGERPRINT = "fingerprint"


class RelationshipType(StrEnum):
    """Evidence-typed graph edges. Every edge must state *why* it exists."""

    CONTAINS_URL = "contains_url"
    REFERENCES_DOMAIN = "references_domain"
    MENTIONS_PHONE = "mentions_phone"
    MENTIONS_EMAIL = "mentions_email"
    RESEMBLES_BRAND = "resembles_brand"
    SHARES_FINGERPRINT = "shares_fingerprint"
    REPORTED_IN = "reported_in"
    CLASSIFIED_AS = "classified_as"


class ReportStatus(StrEnum):
    """Moderation state. Nothing is treated as malicious until VERIFIED."""

    PENDING = "pending"
    VERIFIED = "verified"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"


class ModelKind(StrEnum):
    URL_PHISHING = "url_phishing"
    TEXT_SCAM = "text_scam"


class FeedbackVerdict(StrEnum):
    CORRECT = "correct"
    FALSE_POSITIVE = "false_positive"
    FALSE_NEGATIVE = "false_negative"
