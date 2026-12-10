"""Database CRUD operations for samples, analyses, and analyst notes."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session, joinedload, selectinload

from backend.database.models import Analysis, AnalystNote, Sample


def get_sample_by_sha256(session: Session, sha256: str) -> Sample | None:
    """Retrieve a Sample record by its lowercase SHA-256 hash."""
    return session.scalar(select(Sample).where(Sample.sha256 == sha256))


def get_or_create_sample(
    session: Session,
    *,
    sha256: str,
    file_size: int,
    architecture: str,
) -> tuple[Sample, bool]:
    """Atomically insert a new Sample or reuse an existing one on SHA-256 conflict.

    Uses SQLite ``INSERT ... ON CONFLICT(sha256) DO NOTHING RETURNING id`` so no
    prior read snapshot is opened before acquiring the write lock.
    Returns ``(sample, created)`` without committing the outer transaction.
    """
    stmt = (
        sqlite_insert(Sample)
        .values(
            sha256=sha256,
            file_size=file_size,
            architecture=architecture,
        )
        .on_conflict_do_nothing(index_elements=["sha256"])
        .returning(Sample.id)
    )
    inserted_id = session.scalar(stmt)
    if inserted_id is not None:
        sample = session.get(Sample, inserted_id)
        if sample is None:
            raise RuntimeError("Inserted sample could not be loaded.")
        return sample, True

    existing = get_sample_by_sha256(session, sha256)
    if existing is None:
        raise RuntimeError("Conflicting sample could not be retrieved.")
    return existing, False


def create_analysis(
    session: Session,
    *,
    sample_id: int,
    filename: str,
    headers: dict[str, Any],
    sections: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    feature_vector: dict[str, int | float],
    feature_schema_version: str,
    image_png: bytes | None,
    duration_ms: float,
) -> Analysis:
    """Create and flush a completed static-analysis record without committing."""
    analysis = Analysis(
        sample_id=sample_id,
        model_id=None,
        filename=filename,
        status="complete",
        prediction_status="not_evaluated",
        verdict=None,
        ransomware_score=None,
        headers=headers,
        sections=sections,
        imports=imports,
        feature_vector=feature_vector,
        feature_schema_version=feature_schema_version,
        image_png=image_png,
        duration_ms=duration_ms,
    )
    session.add(analysis)
    session.flush()
    return analysis


def get_analysis_by_id(session: Session, analysis_id: int) -> Analysis | None:
    """Retrieve a single Analysis with its sample, model metadata, and ordered notes."""
    stmt = (
        select(Analysis)
        .options(
            joinedload(Analysis.sample),
            joinedload(Analysis.model_version),
            selectinload(Analysis.notes),
        )
        .where(Analysis.id == analysis_id)
    )
    analysis = session.scalar(stmt)
    if analysis is not None:
        analysis.notes.sort(key=lambda note: (note.created_at, note.id))
    return analysis


def has_earlier_analysis_for_sample(
    session: Session,
    *,
    sample_id: int,
    created_at: datetime,
    analysis_id: int,
) -> bool:
    """Return True if an earlier analysis record exists for the same sample."""
    stmt = (
        select(Analysis.id)
        .where(
            Analysis.sample_id == sample_id,
            tuple_(Analysis.created_at, Analysis.id) < (created_at, analysis_id),
        )
        .limit(1)
    )
    return session.scalar(stmt) is not None


def count_analyses(session: Session) -> int:
    """Return the total number of persisted analyses."""
    return int(session.scalar(select(func.count()).select_from(Analysis)) or 0)


def list_analyses(
    session: Session,
    *,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[Analysis], int]:
    """Return paginated analyses ordered newest-first with total count."""
    total = count_analyses(session)
    stmt = (
        select(Analysis)
        .options(
            joinedload(Analysis.sample),
            joinedload(Analysis.model_version),
        )
        .order_by(Analysis.created_at.desc(), Analysis.id.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list(session.scalars(stmt).all())
    return items, total


def delete_analysis(session: Session, analysis: Analysis) -> None:
    """Delete an analysis (cascading to notes) and clean up unreferenced sample."""
    sample_id = analysis.sample_id
    session.delete(analysis)
    session.flush()

    remaining = int(
        session.scalar(
            select(func.count())
            .select_from(Analysis)
            .where(Analysis.sample_id == sample_id)
        )
        or 0
    )
    if remaining == 0:
        sample = session.get(Sample, sample_id)
        if sample is not None:
            session.delete(sample)
            session.flush()


def create_analyst_note(
    session: Session,
    *,
    analysis_id: int,
    content: str,
) -> AnalystNote:
    """Create and flush an analyst note for an existing analysis."""
    note = AnalystNote(analysis_id=analysis_id, content=content)
    session.add(note)
    session.flush()
    return note


def get_analyst_note_by_id(session: Session, note_id: int) -> AnalystNote | None:
    """Retrieve an analyst note by ID."""
    return session.get(AnalystNote, note_id)


def update_analyst_note(
    session: Session,
    note: AnalystNote,
    *,
    content: str,
) -> AnalystNote:
    """Update analyst note content and flush."""
    note.content = content
    session.add(note)
    session.flush()
    return note


def delete_analyst_note(session: Session, note: AnalystNote) -> None:
    """Delete an analyst note and flush."""
    session.delete(note)
    session.flush()
