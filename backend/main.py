"""FastAPI application entrypoint for Schrödinger's Detector."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, status
from fastapi.requests import Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.config import API_V1_PREFIX, Settings, get_settings
from backend.database.connection import (
    create_db_engine,
    create_session_factory,
    get_db,
    init_db,
)
from backend.schemas import ErrorDetail, ErrorResponse, HealthResponse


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

        # Classifier integration is not implemented in Checkpoint 1; file existence
        # at MODEL_PATH does not establish a valid, loaded inference model.
        return HealthResponse(status="ok", model_available=False)

    return application


app = create_app()
