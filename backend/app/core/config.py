"""Application configuration powered by environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


# phishing-guard/ directory (backend/app/core/config.py -> parents[3])
PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ML_DIR = PROJECT_ROOT / "ml"


class Settings(BaseSettings):
    """Runtime settings with PostgreSQL-ready defaults."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Phishing Guard API"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # CORS origins (browser extension & local admin console)
    allowed_origins: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
        ]
    )

    # PostgreSQL-ready SQLAlchemy connection URL.
    # For local Day 1 dev without Postgres, DB persistence is optional/lazy.
    database_url: str = "postgresql+psycopg2://phishing_guard:phishing_guard@localhost:5432/phishing_guard"
    enable_db_logging: bool = False

    # ML artifact locations
    model_path: Path = DEFAULT_ML_DIR / "artifacts" / "model.joblib"
    metadata_path: Path = DEFAULT_ML_DIR / "artifacts" / "model_metadata.json"
    metrics_path: Path = DEFAULT_ML_DIR / "evaluation" / "metrics.json"

    # Prediction thresholds
    phishing_threshold: float = Field(default=0.50, ge=0.01, le=0.99)
    suspicious_threshold: float = Field(default=0.35, ge=0.01, le=0.98)

    # Input safety limits
    max_url_length: int = Field(default=2048, ge=64, le=8192)

    # Optional API key for future protected admin routes
    admin_api_key: str = ""


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
