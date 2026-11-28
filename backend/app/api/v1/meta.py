"""Health, model status, analytics and public config."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.analyzers.ocr import ocr_languages, ocr_status
from app.analyzers.scam_categories import CATEGORIES
from app.core.config import get_settings
from app.db.models import ScanType
from app.db.session import get_db
from app.schemas.intelligence import (
    AnalyticsOverview,
    HealthResponse,
    ModelHistoryResponse,
    ModelStatus,
    ModelStatusResponse,
    PublicConfig,
)
from app.services import analytics_service
from app.services.ml_registry import TEXT_MODEL_KIND, URL_MODEL_KIND, get_registry
from app.services.risk_engine import ENGINE_VERSION, SAFE_MAX, SUSPICIOUS_MAX

router = APIRouter(tags=["meta"])

APP_VERSION = "1.0.0"


@router.get("/health", response_model=HealthResponse, summary="Service health")
async def health(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    checks: dict[str, str] = {}

    try:
        db.execute(text("SELECT 1"))
        database = "ok"
        checks["database"] = f"connected ({'sqlite' if settings.is_sqlite else 'postgresql'})"
    except Exception as exc:  # noqa: BLE001
        database = "error"
        checks["database"] = f"unreachable: {exc}"

    registry = get_registry()
    url_ok = registry.get(URL_MODEL_KIND).available
    text_ok = registry.get(TEXT_MODEL_KIND).available
    checks["url_model"] = "loaded" if url_ok else (
        registry.get(URL_MODEL_KIND).unavailable_reason or "unavailable"
    )
    checks["text_model"] = "loaded" if text_ok else (
        registry.get(TEXT_MODEL_KIND).unavailable_reason or "unavailable"
    )

    ocr_ok, ocr_reason = ocr_status()
    checks["ocr"] = (
        f"available ({', '.join(ocr_languages())})" if ocr_ok else (ocr_reason or "unavailable")
    )
    checks["retention"] = _retention_check(settings)
    checks["llm_explanations"] = (
        f"AI analyst enabled ({settings.llm_provider}, {settings.resolved_llm_model})"
        if settings.llm_configured
        else "AI analyst not configured - reports are deterministic"
    )

    # The service is usable without models or OCR, so those do not make it
    # unhealthy. Only the database is essential.
    return HealthResponse(
        status="ok" if database == "ok" else "degraded",
        version=APP_VERSION,
        environment=settings.scamx_env,
        database=database,
        models={"url_phishing": url_ok, "text_scam": text_ok},
        ocr=ocr_ok,
        checks=checks,
    )


def _retention_check(settings) -> str:  # noqa: ANN001
    from app.services.retention_service import sweep_state

    if settings.retention_days <= 0:
        return "disabled - data kept indefinitely"
    if settings.retention_sweep_interval_hours <= 0:
        return f"{settings.retention_days} days; background sweep off (run scripts/purge_expired.py)"
    if sweep_state.last_error:
        return f"{settings.retention_days} days; last sweep FAILED: {sweep_state.last_error}"
    last = sweep_state.last
    if last is None:
        return f"{settings.retention_days} days; first sweep pending"
    return (
        f"{settings.retention_days} days; last sweep {last.ran_at:%Y-%m-%d %H:%M} UTC "
        f"removed {last.scans_deleted} scans, {last.reports_deleted} reports"
    )


@router.get(
    "/models/status",
    response_model=ModelStatusResponse,
    summary="Trained model status and measured metrics",
    description=(
        "Metrics are read verbatim from the metadata each training run wrote "
        "from held-out test data. An untrained model reports metrics as null; "
        "SCAMX never substitutes a placeholder figure."
    ),
)
async def models_status() -> ModelStatusResponse:
    registry = get_registry()
    rows = registry.status()
    return ModelStatusResponse(
        models=[ModelStatus(**row) for row in rows],
        any_available=registry.any_available(),
        note=(
            "All figures are measured on held-out test splits by the scripts in "
            "ml/training. The URL model is split by registered domain, so its "
            "accuracy is lower - and more honest - than figures from random URL "
            "splits. See docs/MODELS.md."
        ),
    )


@router.get(
    "/models/history",
    response_model=ModelHistoryResponse,
    summary="Every model version this deployment has recorded",
    description=(
        "One row per trained version, mirrored at startup from the metadata the "
        "training scripts wrote. Metrics are the held-out test figures from that "
        "training run, copied verbatim. Versions whose artifact was later "
        "removed are kept and flagged `artifact_present: false`."
    ),
)
async def models_history(db: Session = Depends(get_db)) -> ModelHistoryResponse:
    from app.services.model_version_service import list_model_versions

    return ModelHistoryResponse(
        versions=list_model_versions(db, get_settings().artifacts_path),
        note=(
            "Figures from different versions are only comparable when they were "
            "measured on the same test split; check dataset_description and "
            "split_strategy before comparing."
        ),
    )


@router.get(
    "/analytics/overview",
    response_model=AnalyticsOverview,
    summary="Dashboard aggregates for this deployment",
)
async def analytics_overview(
    db: Session = Depends(get_db), days: int = Query(default=14, ge=1, le=90)
) -> AnalyticsOverview:
    return analytics_service.overview(db, days=days)


@router.get(
    "/config/public",
    response_model=PublicConfig,
    summary="Non-secret configuration for the frontend",
)
async def public_config() -> PublicConfig:
    settings = get_settings()
    registry = get_registry()
    ocr_ok, ocr_reason = ocr_status()

    return PublicConfig(
        app_name="SCAMX",
        version=APP_VERSION,
        environment=settings.scamx_env,
        engine_version=ENGINE_VERSION,
        risk_bands={
            "SAFE": f"0-{SAFE_MAX}",
            "SUSPICIOUS": f"{SAFE_MAX + 1}-{SUSPICIOUS_MAX}",
            "DANGEROUS": f"{SUSPICIOUS_MAX + 1}-100",
            "INSUFFICIENT_EVIDENCE": "not scored",
        },
        scan_types=[t.value for t in ScanType],
        scam_categories=[
            {
                "code": c.code,
                "label": c.label,
                "description": c.description,
                "channel": c.channel,
                "is_fraud": c.is_fraud,
            }
            for c in CATEGORIES
        ],
        limits={
            "max_upload_bytes": settings.max_upload_bytes,
            "max_text_length": settings.max_text_length,
        },
        capabilities={
            "url_model": registry.get(URL_MODEL_KIND).available,
            "text_model": registry.get(TEXT_MODEL_KIND).available,
            "ocr": ocr_ok,
            "llm_explanations": settings.llm_configured,
            "moderation": settings.moderation_enabled,
        },
        privacy={
            "stores_raw_content": settings.store_raw_content,
            "stores_screenshots": settings.store_screenshots,
            "retention_days": settings.retention_days,
            # 0 when no in-process sweep runs; purging then depends on an
            # external scheduler running scripts/purge_expired.py.
            "retention_sweep_interval_hours": (
                settings.retention_sweep_interval_hours if settings.retention_days > 0 else 0
            ),
            "passive_url_analysis_only": True,
            "notice": (
                "Submitted content is analysed locally by this deployment. With "
                "STORE_RAW_CONTENT disabled (the default), message bodies are not "
                "written to the database - only derived evidence, extracted "
                "indicators, a 240-character preview and a salted fingerprint. "
                "Uploaded screenshots are processed in memory and discarded. "
                "SCAMX never fetches a submitted URL and never shares submitted "
                "content with a third party unless you configure an LLM provider."
            ),
        },
        llm_explanations_enabled=settings.llm_configured,
        ai_provider=settings.llm_provider if settings.llm_configured else None,
        ai_model=settings.resolved_llm_model if settings.llm_configured else None,
        ocr_available=ocr_ok,
        ocr_unavailable_reason=ocr_reason,
    )
