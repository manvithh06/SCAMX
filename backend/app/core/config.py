"""Application configuration, loaded from environment variables."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Repository root: backend/app/core/config.py -> parents[3]
REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Typed application settings.

    Values come from the process environment, falling back to a `.env` file at
    the repository root. No secret ever has a usable default.
    """

    model_config = SettingsConfigDict(
        env_file=(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Core ---
    scamx_env: Literal["development", "production"] = "development"
    log_level: str = "INFO"
    api_v1_prefix: str = "/api/v1"

    # --- Database ---
    database_url: str = "sqlite:///./scamx.db"

    # --- CORS ---
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Host header allowlist, enforced in production only. Comma-separated.
    # Defaults to "*" because the service is normally reached through a reverse
    # proxy (nginx in docker-compose) on an internal network, where the Host is
    # whatever the proxy sends and a narrow list silently 400s every request -
    # including the container healthcheck. Set it explicitly when the service
    # is exposed directly to the internet.
    allowed_hosts: str = "*"

    # --- Rate limiting ---
    rate_limit_scan: str = "30/minute"
    rate_limit_default: str = "120/minute"
    rate_limit_report: str = "10/minute"

    # --- Limits ---
    max_upload_bytes: int = 5 * 1024 * 1024
    max_text_length: int = 20_000

    # --- Privacy ---
    store_raw_content: bool = False
    store_screenshots: bool = False
    retention_days: int = 90
    # How often the in-process reaper applies RETENTION_DAYS. 0 disables the
    # background sweep (e.g. when running scripts/purge_expired.py from cron).
    retention_sweep_interval_hours: float = 24.0
    fingerprint_salt: str = "change-me-in-production"

    # --- Moderation ---
    # Shared secret for changing community-report status. Empty (the default)
    # disables moderation entirely: SCAMX has no user accounts, so an open
    # moderation endpoint would let anyone mark an indicator "verified".
    moderation_token: str = ""

    # --- OCR ---
    tessdata_prefix: str = "./backend/data/tessdata"
    ocr_enabled: bool = True

    # --- ML ---
    ml_artifacts_dir: str = "./ml/artifacts"

    # --- LLM ---
    llm_provider: Literal["none", "anthropic", "openai"] = "none"
    llm_api_key: str = ""
    llm_model: str = "claude-sonnet-5"
    llm_base_url: str = ""
    llm_timeout_seconds: int = 20

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()

    # --- Derived helpers ---
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()] or ["*"]

    @property
    def artifacts_path(self) -> Path:
        p = Path(self.ml_artifacts_dir)
        return p if p.is_absolute() else (REPO_ROOT / p).resolve()

    @property
    def tessdata_path(self) -> Path:
        p = Path(self.tessdata_prefix)
        return p if p.is_absolute() else (REPO_ROOT / p).resolve()

    @property
    def llm_configured(self) -> bool:
        """True only when a provider *and* a key are present."""
        return self.llm_provider != "none" and bool(self.llm_api_key.strip())

    @property
    def moderation_enabled(self) -> bool:
        return bool(self.moderation_token.strip())

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def resolved_database_url(self) -> str:
        """DATABASE_URL with any relative SQLite path anchored to the repo root.

        Without this, `sqlite:///./scamx.db` means a different file depending on
        the working directory: the app started from the repo root and Alembic run
        from `backend/` would silently use two separate databases.
        """
        url = self.database_url
        prefix = "sqlite:///"
        if not url.startswith(prefix):
            return url
        path = url[len(prefix) :]
        if path.startswith("/") or path == ":memory:" or not path:
            return url
        return f"{prefix}{(REPO_ROOT / path).resolve()}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
