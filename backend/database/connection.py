"""SQLite engine, session lifecycle, and database initialization helpers."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fastapi import Request
from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from backend.config import get_settings
from backend.database.models import Base


def _build_sqlite_url(database_path: Path | str) -> tuple[URL, bool]:
    """Return a SQLAlchemy SQLite URL and whether it targets an in-memory DB."""
    if isinstance(database_path, str) and database_path == ":memory:":
        return URL.create("sqlite", database=":memory:"), True

    resolved = Path(database_path).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return URL.create("sqlite", database=str(resolved)), False


def create_db_engine(
    database_path: Path | str | None = None,
    *,
    echo: bool = False,
) -> Engine:
    """Create a SQLite SQLAlchemy engine with foreign-key enforcement enabled."""
    target_path = database_path if database_path is not None else get_settings().database_path
    database_url, is_memory = _build_sqlite_url(target_path)

    engine = create_engine(
        database_url,
        echo=echo,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any) -> None:
        # Disable Python sqlite3's implicit legacy transaction handling so
        # SQLAlchemy explicitly controls physical transactions and SAVEPOINTs.
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        if not is_memory:
            cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _begin_sqlite_transaction(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy session factory."""
    return sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def init_db(engine: Engine) -> None:
    """Create all documented database tables if they do not exist."""
    Base.metadata.create_all(bind=engine)


def get_db(request: Request) -> Iterator[Session]:
    """FastAPI dependency yielding a managed database session per request."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
