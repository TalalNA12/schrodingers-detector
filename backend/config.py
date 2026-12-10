"""Application configuration for Schrödinger's Detector backend."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
API_V1_PREFIX = "/api/v1"
DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB


def _resolve_project_path(raw_path: str | Path) -> Path:
    """Resolve relative paths against the repository root."""
    path = Path(raw_path)
    if path.is_absolute():
        return path
    return (PROJECT_ROOT / path).resolve()


class Settings(BaseModel):
    """Validated backend configuration loaded from environment variables."""

    app_host: str = Field(default="127.0.0.1", min_length=1)
    app_port: int = Field(default=8000, ge=1, le=65535)
    frontend_port: int = Field(default=8501, ge=1, le=65535)
    api_base_url: str = Field(default="http://127.0.0.1:8000/api/v1", min_length=1)
    database_path: Path = Field(
        default_factory=lambda: _resolve_project_path("storage/analyses.sqlite3")
    )
    max_upload_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_BYTES, gt=0)
    max_concurrent_analyses: int = Field(default=2, ge=1, le=16)
    model_path: Path = Field(
        default_factory=lambda: _resolve_project_path("model_artifacts/lightgbm.txt")
    )

    @field_validator("database_path", "model_path", mode="before")
    @classmethod
    def _validate_path(cls, value: Any) -> Path:
        if isinstance(value, Path):
            return _resolve_project_path(value)
        if isinstance(value, str) and value.strip():
            return _resolve_project_path(value.strip())
        raise ValueError("Path configuration must be a non-empty string or Path.")


def get_settings() -> Settings:
    """Build settings from process environment variables with safe local defaults."""
    raw: dict[str, Any] = {}
    env_mapping = {
        "APP_HOST": "app_host",
        "APP_PORT": "app_port",
        "FRONTEND_PORT": "frontend_port",
        "API_BASE_URL": "api_base_url",
        "DATABASE_PATH": "database_path",
        "MAX_UPLOAD_BYTES": "max_upload_bytes",
        "MAX_CONCURRENT_ANALYSES": "max_concurrent_analyses",
        "MODEL_PATH": "model_path",
    }
    for env_key, field_name in env_mapping.items():
        value = os.environ.get(env_key)
        if value is not None and value.strip() != "":
            raw[field_name] = value.strip()
    return Settings(**raw)
