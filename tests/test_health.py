"""Tests for FastAPI application startup and the health endpoint."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.database.connection import get_db
from backend.main import create_app


def test_health_endpoint_returns_documented_payload(client: TestClient) -> None:
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "model_available": False}


def test_health_endpoint_reports_model_unavailable_even_when_dummy_file_exists(
    tmp_path: Path,
) -> None:
    dummy_model = tmp_path / "dummy_model.txt"
    dummy_model.write_text("inert dummy file", encoding="utf-8")

    settings = Settings(
        database_path=tmp_path / "health_dummy_model.sqlite3",
        model_path=dummy_model,
    )
    app = create_app(settings=settings)

    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "model_available": False}


def test_health_endpoint_reports_503_without_traceback_when_db_fails(
    tmp_path: Path,
) -> None:
    settings = Settings(
        database_path=tmp_path / "health_err.sqlite3",
        model_path=tmp_path / "missing_model.txt",
    )
    app = create_app(settings=settings)

    class _BrokenSession:
        def execute(self, _statement: object) -> None:
            raise SQLAlchemyError("simulated database failure")

    def _broken_get_db() -> Session:  # type: ignore[misc]
        yield _BrokenSession()  # type: ignore[misc]

    app.dependency_overrides[get_db] = _broken_get_db

    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/health")

    assert response.status_code == 503
    payload = response.json()
    assert payload == {
        "detail": {
            "code": "DATABASE_UNAVAILABLE",
            "message": "Database service is unavailable.",
        }
    }
