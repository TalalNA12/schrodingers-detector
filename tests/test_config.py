"""Tests for backend application configuration."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.config import PROJECT_ROOT, Settings, get_settings


def test_default_settings_use_safe_local_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "APP_HOST",
        "APP_PORT",
        "FRONTEND_PORT",
        "API_BASE_URL",
        "DATABASE_PATH",
        "MAX_UPLOAD_BYTES",
        "MODEL_PATH",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = get_settings()

    assert settings.app_host == "127.0.0.1"
    assert settings.app_port == 8000
    assert settings.frontend_port == 8501
    assert settings.api_base_url == "http://127.0.0.1:8000/api/v1"
    assert settings.max_upload_bytes == 10_485_760
    assert settings.database_path == (PROJECT_ROOT / "storage/analyses.sqlite3").resolve()
    assert settings.model_path == (PROJECT_ROOT / "model_artifacts/lightgbm.txt").resolve()


def test_relative_paths_resolve_independently_of_cwd(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_PATH", "storage/custom.sqlite3")
    monkeypatch.setenv("MODEL_PATH", "model_artifacts/custom.txt")

    settings = get_settings()

    assert settings.database_path == (PROJECT_ROOT / "storage/custom.sqlite3").resolve()
    assert settings.model_path == (PROJECT_ROOT / "model_artifacts/custom.txt").resolve()


def test_absolute_database_path_is_preserved(tmp_path: Path) -> None:
    abs_db = (tmp_path / "isolated.sqlite3").resolve()
    settings = Settings(database_path=abs_db)

    assert settings.database_path == abs_db
