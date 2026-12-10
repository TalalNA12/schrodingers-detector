"""Shared pytest fixtures using isolated temporary SQLite databases."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.database.connection import (
    create_db_engine,
    create_session_factory,
    init_db,
)
from backend.main import create_app


@pytest.fixture()
def temp_db_path(tmp_path: Path) -> Path:
    """Return an isolated temporary SQLite file path."""
    return tmp_path / "test_analyses.sqlite3"


@pytest.fixture()
def db_engine(temp_db_path: Path) -> Iterator[Engine]:
    """Create and initialize an isolated SQLite engine for a test."""
    engine = create_db_engine(temp_db_path)
    init_db(engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(db_engine: Engine) -> Iterator[Session]:
    """Yield an isolated SQLAlchemy session."""
    session_factory = create_session_factory(db_engine)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def test_settings(temp_db_path: Path, tmp_path: Path) -> Settings:
    """Create isolated settings pointing to temporary paths."""
    return Settings(
        database_path=temp_db_path,
        model_path=tmp_path / "missing_model.txt",
    )


@pytest.fixture()
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient with lifespan initialized against a temp DB."""
    app = create_app(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client
