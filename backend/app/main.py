"""SCAMX FastAPI application."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.db.base import Base
from app.db.session import engine

logger = logging.getLogger("scamx")

DESCRIPTION = """
**SCAMX** detects, investigates and explains phishing URLs, scam SMS, suspicious
emails and screenshot-based scams.

### What this API does and does not do

* **URL analysis is passive.** SCAMX never issues an HTTP request to a submitted
  address. Findings describe the URL string and its domain name, never the
  content of the page.
* **No external threat feeds.** There is no WHOIS, DNS, blocklist or
  reputation-service lookup. If a response mentions a fact, that fact came from
  the submitted content or from SCAMX's own local brand reference.
* **Risk score and model confidence are different things.** `risk_score` is a
  0-100 composite from a documented evidence-weighting algorithm;
  `model_confidence` is a classifier's own probability. Neither is a calibrated
  likelihood of fraud.
* **Evidence is typed.** Each item is an `observation` (a fact about the input)
  or an `inference` (our interpretation), and names its `source`.
* **Metrics are measured.** Figures under `/models/status` come from held-out
  test splits recorded at training time. Nothing is estimated or illustrative.
* **Community reports are not verdicts.** They record that a user reported
  something. Only a report an operator has VERIFIED (via the token-gated
  moderation endpoint) is read by the risk engine, as one capped evidence item
  on scans made afterwards. Existing verdicts are never rewritten.
"""


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN201
    settings = get_settings()
    configure_logging(settings.log_level)
    logger.info(
        "Starting SCAMX (env=%s, db=%s)",
        settings.scamx_env,
        "sqlite" if settings.is_sqlite else "postgresql",
    )

    # Alembic owns the schema. In development we additionally create any missing
    # tables so a fresh clone works before migrations are run; this is a no-op
    # once `alembic upgrade head` has been applied.
    if settings.scamx_env == "development":
        Base.metadata.create_all(bind=engine)
        logger.info("Ensured development schema exists")

    # Load models eagerly so the first scan is not slowed by disk I/O, and so
    # startup logs state plainly whether inference is available.
    from app.services.ml_registry import get_registry

    registry = get_registry()
    for row in registry.status():
        if row["available"]:
            logger.info(
                "Model ready: %s %s v%s", row["kind"], row["name"], row["version"]
            )
        else:
            logger.warning(
                "Model unavailable: %s - %s", row["kind"], row["unavailable_reason"]
            )

    # Mirror model metadata into model_versions so the API can report history.
    # Never fatal: a database or metadata problem must not stop the service.
    try:
        from app.db.session import SessionLocal
        from app.services.model_version_service import sync_model_versions

        with SessionLocal() as db:
            synced = sync_model_versions(db, registry, settings.artifacts_path)
        logger.info(
            "Model history: %d new, %d refreshed version record(s)%s",
            synced.created,
            synced.updated,
            f", skipped {', '.join(synced.skipped)}" if synced.skipped else "",
        )
    except Exception:  # noqa: BLE001
        logger.exception("Could not sync model_versions; history endpoint may be stale")

    from app.analyzers.ocr import ocr_status

    ok, reason = ocr_status()
    logger.info("OCR available" if ok else f"OCR unavailable - {reason}")

    if not settings.llm_configured:
        logger.info("LLM not configured - using deterministic explanations")
    if settings.fingerprint_salt == "change-me-in-production":
        logger.warning(
            "FINGERPRINT_SALT is the default value. Set a unique salt before "
            "any real deployment."
        )
    if settings.scamx_env == "production" and settings.allowed_host_list == ["*"]:
        logger.warning(
            "ALLOWED_HOSTS is '*', so any Host header is accepted. This is fine "
            "behind a reverse proxy that validates Host, but set it to your real "
            "hostnames if the service is exposed directly."
        )

    sweep_task: asyncio.Task | None = None
    if settings.retention_days > 0 and settings.retention_sweep_interval_hours > 0:
        from app.services.retention_service import sweep_forever

        sweep_task = asyncio.create_task(
            sweep_forever(settings.retention_sweep_interval_hours), name="retention-sweep"
        )
        logger.info(
            "Retention: purging data older than %d days every %gh",
            settings.retention_days,
            settings.retention_sweep_interval_hours,
        )
    elif settings.retention_days > 0:
        logger.info(
            "Retention: %d days, background sweep disabled - run "
            "scripts/purge_expired.py on a schedule",
            settings.retention_days,
        )
    else:
        logger.info("Retention: disabled (RETENTION_DAYS=0), data kept indefinitely")

    yield

    if sweep_task is not None:
        sweep_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await sweep_task
    logger.info("SCAMX shutting down")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="SCAMX API",
        description=DESCRIPTION,
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        contact={"name": "SCAMX", "url": "https://github.com/manvithh06/SCAMX"},
        license_info={"name": "MIT"},
    )

    register_error_handlers(app)

    # CORS is restricted to the configured origins. Credentials are not used
    # (there is no auth), so no cookie can be replayed cross-origin.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "X-Moderation-Token"],
        max_age=600,
    )

    if settings.scamx_env == "production":
        # Blocks Host-header spoofing. The list must include whatever Host the
        # reverse proxy forwards, which in a container network is the service
        # name - hardcoding localhost here 400s every proxied request.
        app.add_middleware(
            TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list
        )

    app.include_router(api_router, prefix=settings.api_v1_prefix)

    @app.get("/", include_in_schema=False)
    async def root() -> dict:
        return {
            "name": "SCAMX API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": f"{settings.api_v1_prefix}/health",
        }

    return app


app = create_app()
