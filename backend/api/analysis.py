"""Analysis submission, image retrieval, and JSON report API routes."""

from __future__ import annotations

import threading
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import ClientDisconnect

from backend.config import Settings
from backend.database import crud
from backend.database.connection import get_db
from backend.modules.ingestion import IngestionError
from backend.modules.pe_extractor import PEExtractionError
from backend.modules.pipeline import ImageGenerationError, run_analysis_pipeline
from backend.modules.reporting import build_json_report
from backend.schemas import AnalysisDetailResponse, ErrorDetail, ErrorResponse

router = APIRouter(tags=["analyses"])

_READ_CHUNK_SIZE = 64 * 1024  # 64 KiB

_UPLOAD_OPENAPI_EXTRA = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {
                        "file": {
                            "type": "string",
                            "format": "binary",
                            "description": "Windows PE executable file (max 10 MiB).",
                        }
                    },
                }
            }
        },
    }
}


def _error_response(status_code: int, code: str, message: str) -> JSONResponse:
    payload = ErrorResponse(detail=ErrorDetail(code=code, message=message))
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def _run_pipeline_in_worker(
    session_factory: sessionmaker[Session],
    *,
    raw_bytes: bytes | bytearray,
    filename: str | None,
    max_upload_bytes: int,
) -> AnalysisDetailResponse:
    """Create, use, and close the SQLAlchemy Session inside the worker thread."""
    with session_factory() as session:
        return run_analysis_pipeline(
            session,
            raw_bytes=raw_bytes,
            filename=filename,
            max_upload_bytes=max_upload_bytes,
        )


@router.post(
    "/analyses",
    response_model=AnalysisDetailResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ErrorResponse,
            "description": "Backend analysis admission capacity exhausted; retry shortly.",
        }
    },
    openapi_extra=_UPLOAD_OPENAPI_EXTRA,
)
async def create_analysis_endpoint(
    request: Request,
) -> AnalysisDetailResponse | JSONResponse:
    """Upload a PE file via multipart field 'file', analyze it, and persist results."""
    app_settings: Settings = request.app.state.settings
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    semaphore: threading.BoundedSemaphore = request.app.state.analysis_semaphore
    max_upload_bytes = app_settings.max_upload_bytes

    if not semaphore.acquire(blocking=False):
        return _error_response(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "ANALYSIS_CAPACITY_EXHAUSTED",
            "Analysis service is at capacity. Please retry shortly.",
        )

    gate_lock = threading.Lock()
    async_exited = False
    worker_started = False

    def _run_guarded_worker(
        *,
        raw_bytes: bytes | bytearray,
        filename: str | None,
    ) -> AnalysisDetailResponse | None:
        nonlocal worker_started
        with gate_lock:
            if async_exited:
                return None
            worker_started = True
        try:
            return _run_pipeline_in_worker(
                session_factory,
                raw_bytes=raw_bytes,
                filename=filename,
                max_upload_bytes=max_upload_bytes,
            )
        finally:
            semaphore.release()

    form = None
    try:
        try:
            try:
                form = await request.form(
                    max_files=1,
                    max_fields=0,
                    max_part_size=max_upload_bytes,
                )
            except ClientDisconnect:
                return _error_response(
                    499,
                    "CLIENT_DISCONNECTED",
                    "Client disconnected during upload.",
                )
            except (MultiPartException, StarletteHTTPException) as exc:
                msg = str(getattr(exc, "detail", exc)).lower()
                if "size" in msg or "exceeded" in msg or "large" in msg:
                    return _error_response(
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        "PAYLOAD_TOO_LARGE",
                        f"File exceeds maximum allowed size of {max_upload_bytes} bytes.",
                    )
                return _error_response(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "INVALID_MULTIPART",
                    "Malformed or unsupported multipart upload request.",
                )

            keys = list(form.keys())
            if keys != ["file"]:
                return _error_response(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "INVALID_MULTIPART",
                    "Request must contain exactly one multipart file field named 'file'.",
                )

            upload = form.get("file")
            if not isinstance(upload, UploadFile):
                return _error_response(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "INVALID_MULTIPART",
                    "Multipart field 'file' must be an uploaded file.",
                )

            buf = bytearray()
            try:
                while True:
                    chunk = await upload.read(_READ_CHUNK_SIZE)
                    if not chunk:
                        break
                    if len(buf) + len(chunk) > max_upload_bytes:
                        return _error_response(
                            status.HTTP_413_CONTENT_TOO_LARGE,
                            "PAYLOAD_TOO_LARGE",
                            f"File exceeds maximum allowed size of {max_upload_bytes} bytes.",
                        )
                    buf.extend(chunk)
            except ClientDisconnect:
                return _error_response(
                    499,
                    "CLIENT_DISCONNECTED",
                    "Client disconnected during upload.",
                )

            try:
                result = await run_in_threadpool(
                    _run_guarded_worker,
                    raw_bytes=buf,
                    filename=upload.filename,
                )
                if result is None:
                    return _error_response(
                        499,
                        "CLIENT_DISCONNECTED",
                        "Client disconnected before analysis started.",
                    )
                return result
            except IngestionError as exc:
                return _error_response(exc.status_code, exc.code, exc.message)
            except PEExtractionError as exc:
                return _error_response(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, exc.code, exc.message
                )
            except ImageGenerationError as exc:
                return _error_response(
                    status.HTTP_500_INTERNAL_SERVER_ERROR, exc.code, exc.message
                )
        finally:
            # FormData.close() closes every UploadFile in form once without redundant calls.
            if form is not None:
                await form.close()
    finally:
        # Outer finally contains no await points, guaranteeing semaphore release even if
        # form.close() raises or is cancelled before the worker owns the slot.
        with gate_lock:
            async_exited = True
            should_release = not worker_started
        if should_release:
            semaphore.release()


@router.get("/analyses/{analysis_id}/image")
def get_analysis_image_endpoint(
    analysis_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Return the derived PNG image for an analysis when available."""
    analysis = crud.get_analysis_by_id(db, analysis_id)
    if analysis is None:
        return _error_response(
            status.HTTP_404_NOT_FOUND,
            "ANALYSIS_NOT_FOUND",
            "Analysis record was not found.",
        )
    if analysis.image_png is None:
        return _error_response(
            status.HTTP_404_NOT_FOUND,
            "IMAGE_UNAVAILABLE",
            "Derived binary image is not available for this analysis.",
        )
    return Response(content=analysis.image_png, media_type="image/png")


@router.get("/analyses/{analysis_id}/report")
def get_analysis_report_endpoint(
    analysis_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Download the structured JSON forensic report for an analysis."""
    analysis = crud.get_analysis_by_id(db, analysis_id)
    if analysis is None:
        return _error_response(
            status.HTTP_404_NOT_FOUND,
            "ANALYSIS_NOT_FOUND",
            "Analysis record was not found.",
        )

    duplicate = crud.has_earlier_analysis_for_sample(
        db,
        sample_id=analysis.sample_id,
        created_at=analysis.created_at,
        analysis_id=analysis.id,
    )
    report_filename, report_bytes = build_json_report(analysis, duplicate=duplicate)
    return Response(
        content=report_bytes,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{report_filename}"',
        },
    )
