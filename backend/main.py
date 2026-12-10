"""FastAPI application entrypoint for Schrödinger's Detector."""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, status
from fastapi.requests import Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.api.analysis import router as analysis_router
from backend.api.history import router as history_router
from backend.config import API_V1_PREFIX, Settings, get_settings
from backend.database.connection import (
    create_db_engine,
    create_session_factory,
    get_db,
    init_db,
)
from backend.schemas import ErrorDetail, ErrorResponse, HealthResponse

# Multipart boundary and header framing allowance above MAX_UPLOAD_BYTES.
MULTIPART_OVERHEAD_BYTES = 64 * 1024


class _RequestBodyTooLargeError(Exception):
    """Raised when streamed HTTP request bytes exceed the bounded upload limit."""


class BoundedUploadMiddleware:
    """Enforce a hard total HTTP request-body limit on POST /analyses during receipt."""

    def __init__(self, app: ASGIApp, *, max_upload_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_upload_bytes + MULTIPART_OVERHEAD_BYTES
        self.target_path = f"{API_V1_PREFIX}/analyses"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != self.target_path
        ):
            await self.app(scope, receive, send)
            return

        for header_name, header_value in scope.get("headers", []):
            if header_name.lower() == b"content-length":
                try:
                    declared_length = int(header_value.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    response = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content=ErrorResponse(
                            detail=ErrorDetail(
                                code="INVALID_CONTENT_LENGTH",
                                message="Invalid Content-Length header.",
                            )
                        ).model_dump(),
                    )
                    await response(scope, receive, send)
                    return

                if declared_length < 0:
                    response = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content=ErrorResponse(
                            detail=ErrorDetail(
                                code="INVALID_CONTENT_LENGTH",
                                message="Invalid Content-Length header.",
                            )
                        ).model_dump(),
                    )
                    await response(scope, receive, send)
                    return

                if declared_length > self.max_body_bytes:
                    response = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content=ErrorResponse(
                            detail=ErrorDetail(
                                code="PAYLOAD_TOO_LARGE",
                                message="Request body exceeds maximum allowed upload limit.",
                            )
                        ).model_dump(),
                    )
                    await response(scope, receive, send)
                    return

        bytes_received = 0
        response_started = False

        async def bounded_receive() -> Message:
            nonlocal bytes_received
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                bytes_received += len(body)
                if bytes_received > self.max_body_bytes:
                    raise _RequestBodyTooLargeError()
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracked_send)
        except _RequestBodyTooLargeError:
            if not response_started:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content=ErrorResponse(
                        detail=ErrorDetail(
                            code="PAYLOAD_TOO_LARGE",
                            message="Request body exceeds maximum allowed upload limit.",
                        )
                    ).model_dump(),
                )
                await response(scope, receive, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        engine = create_db_engine(resolved_settings.database_path)
        try:
            init_db(engine)
            session_factory = create_session_factory(engine)

            app_instance.state.settings = resolved_settings
            app_instance.state.engine = engine
            app_instance.state.session_factory = session_factory
            app_instance.state.analysis_semaphore = threading.BoundedSemaphore(
                resolved_settings.max_concurrent_analyses
            )

            yield
        finally:
            engine.dispose()

    application = FastAPI(
        title="Schrödinger's Detector API",
        description=(
            "Static PE analysis backend for the COMSATS University Islamabad "
            "BS Cyber Security FYP-I prototype."
        ),
        version="0.1.0-fyp1",
        lifespan=lifespan,
    )

    @application.exception_handler(Exception)
    async def _unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        payload = ErrorResponse(
            detail=ErrorDetail(
                code="INTERNAL_ERROR",
                message="An unexpected internal error occurred.",
            )
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=payload.model_dump(),
        )

    @application.get(
        f"{API_V1_PREFIX}/health",
        response_model=HealthResponse,
        status_code=status.HTTP_200_OK,
        tags=["health"],
    )
    def health_check(
        db: Annotated[Session, Depends(get_db)],
    ) -> HealthResponse | JSONResponse:
        try:
            db.execute(text("SELECT 1"))
        except SQLAlchemyError:
            payload = ErrorResponse(
                detail=ErrorDetail(
                    code="DATABASE_UNAVAILABLE",
                    message="Database service is unavailable.",
                )
            )
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=payload.model_dump(),
            )

        # Classifier integration is not implemented yet; file existence at
        # MODEL_PATH does not establish a valid, loaded inference model.
        return HealthResponse(status="ok", model_available=False)

    application.include_router(analysis_router, prefix=API_V1_PREFIX)
    application.include_router(history_router, prefix=API_V1_PREFIX)
    application.add_middleware(
        BoundedUploadMiddleware,
        max_upload_bytes=resolved_settings.max_upload_bytes,
    )

    return application


app = create_app()
