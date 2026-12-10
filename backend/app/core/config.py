"""Secure configuration management for CloudSentinel."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]

INSECURE_DEFAULTS = {
    "",
    "changeme",
    "change-me",
    "default",
    "secret",
    "dev-only-secret-do-not-use-in-production-0000",
    "replace-with-32-byte-cryptographic-secret",
}


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="CLOUDSENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CloudSentinel"
    app_version: str = "1.0.0"
    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    database_url: str = Field(
        default=f"sqlite:///{(REPO_ROOT / 'cloudsentinel_app.db').as_posix()}"
    )

    secret_key: str = Field(
        default="dev-only-secret-do-not-use-in-production-0000"
    )
    session_cookie_name: str = "cs_session"
    csrf_cookie_name: str = "cs_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    session_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )
    allow_e2b_preview_origins: bool = True

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    max_records_per_import: int = Field(default=25000, ge=1, le=200000)
    event_retention_days: int = Field(default=90, ge=1, le=3650)

    login_rate_limit_attempts: int = Field(default=8, ge=3, le=100)
    login_rate_limit_window_seconds: int = Field(default=300, ge=30, le=3600)

    aws_connector_enabled: bool = False
    rules_directory: Path = Field(default=REPO_ROOT / "detection-rules")
    sample_data_directory: Path = Field(default=REPO_ROOT / "sample-data")
    seed_demo_on_startup: bool = False

    @model_validator(mode="after")
    def validate_production_security(self) -> Settings:
        if self.environment == "production":
            if self.secret_key in INSECURE_DEFAULTS or len(self.secret_key) < 32:
                raise ValueError(
                    "Production startup rejected: CLOUDSENTINEL_SECRET_KEY must be a "
                    "non-default cryptographic secret of at least 32 characters."
                )
            if not self.cookie_secure:
                raise ValueError(
                    "Production startup rejected: CLOUDSENTINEL_COOKIE_SECURE must be true."
                )
            if self.database_url.startswith("sqlite"):
                raise ValueError(
                    "Production startup rejected: PostgreSQL DATABASE_URL is required in production."
                )
            if self.seed_demo_on_startup:
                raise ValueError(
                    "Production startup rejected: demo seeding cannot be enabled in production."
                )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
