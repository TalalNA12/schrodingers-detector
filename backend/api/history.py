"""Analysis history and analyst-note CRUD API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from backend.database import crud
from backend.database.connection import get_db
from backend.schemas import (
    AnalysisDetailResponse,
    AnalysisListResponse,
    AnalystNoteCreate,
    AnalystNoteOut,
    AnalystNoteUpdate,
    ErrorDetail,
    ErrorResponse,
    build_analysis_detail_response,
    build_analysis_summary,
)

router = APIRouter(tags=["history"])


def _not_found(code: str, message: str) -> JSONResponse:
    payload = ErrorResponse(detail=ErrorDetail(code=code, message=message))
    return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content=payload.model_dump())


@router.get("/analyses", response_model=AnalysisListResponse, status_code=status.HTTP_200_OK)
def list_analyses_endpoint(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AnalysisListResponse:
    """List paginated analysis summaries ordered newest-first."""
    items, total = crud.list_analyses(db, limit=limit, offset=offset)
    return AnalysisListResponse(
        items=[build_analysis_summary(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/analyses/{analysis_id}",
    response_model=AnalysisDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_analysis_endpoint(
    analysis_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> AnalysisDetailResponse | JSONResponse:
    """Retrieve a full persisted analysis result including analyst notes."""
    analysis = crud.get_analysis_by_id(db, analysis_id)
    if analysis is None:
        return _not_found("ANALYSIS_NOT_FOUND", "Analysis record was not found.")

    duplicate = crud.has_earlier_analysis_for_sample(
        db,
        sample_id=analysis.sample_id,
        created_at=analysis.created_at,
        analysis_id=analysis.id,
    )
    return build_analysis_detail_response(analysis, duplicate=duplicate)


@router.delete("/analyses/{analysis_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_analysis_endpoint(
    analysis_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete an analysis and its associated notes, retaining shared sample identities."""
    analysis = crud.get_analysis_by_id(db, analysis_id)
    if analysis is None:
        return _not_found("ANALYSIS_NOT_FOUND", "Analysis record was not found.")

    try:
        crud.delete_analysis(db, analysis)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/analyses/{analysis_id}/notes",
    response_model=AnalystNoteOut,
    status_code=status.HTTP_201_CREATED,
)
def create_note_endpoint(
    analysis_id: int,
    payload: AnalystNoteCreate,
    db: Annotated[Session, Depends(get_db)],
) -> AnalystNoteOut | JSONResponse:
    """Create a validated analyst note attached to an analysis."""
    analysis = crud.get_analysis_by_id(db, analysis_id)
    if analysis is None:
        return _not_found("ANALYSIS_NOT_FOUND", "Analysis record was not found.")

    try:
        note = crud.create_analyst_note(db, analysis_id=analysis_id, content=payload.content)
        db.commit()
        db.refresh(note)
    except Exception:
        db.rollback()
        raise
    return AnalystNoteOut.model_validate(note)


@router.patch(
    "/notes/{note_id}",
    response_model=AnalystNoteOut,
    status_code=status.HTTP_200_OK,
)
def update_note_endpoint(
    note_id: int,
    payload: AnalystNoteUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> AnalystNoteOut | JSONResponse:
    """Update an existing analyst note's content."""
    note = crud.get_analyst_note_by_id(db, note_id)
    if note is None:
        return _not_found("NOTE_NOT_FOUND", "Analyst note was not found.")

    try:
        crud.update_analyst_note(db, note, content=payload.content)
        db.commit()
        db.refresh(note)
    except Exception:
        db.rollback()
        raise
    return AnalystNoteOut.model_validate(note)


@router.delete("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_note_endpoint(
    note_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete an analyst note by ID."""
    note = crud.get_analyst_note_by_id(db, note_id)
    if note is None:
        return _not_found("NOTE_NOT_FOUND", "Analyst note was not found.")

    try:
        crud.delete_analyst_note(db, note)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return Response(status_code=status.HTTP_204_NO_CONTENT)
