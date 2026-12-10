"""Pydantic schemas for Schrödinger's Detector REST API."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

if TYPE_CHECKING:
    from backend.database.models import Analysis

STATIC_ANALYSIS_LIMITATIONS: tuple[str, ...] = (
    "Static analysis only; file safety is not established.",
)


class HealthResponse(BaseModel):
    """Health check response matching docs/api_contract.md."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    model_available: bool = False


class ErrorDetail(BaseModel):
    """Structured error payload for controlled API error responses."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str


class ErrorResponse(BaseModel):
    """Standard error wrapper matching docs/api_contract.md."""

    model_config = ConfigDict(extra="forbid")

    detail: ErrorDetail


class SampleInfo(BaseModel):
    """Sample identity and submission metadata in API responses."""

    model_config = ConfigDict(extra="forbid")

    id: int
    sha256: str
    filename: str
    file_size: int
    architecture: str


class PredictionInfo(BaseModel):
    """Model prediction status and optional classification output."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["not_evaluated", "complete", "error"] = "not_evaluated"
    verdict: Literal["benign", "ransomware"] | None = None
    ransomware_score: float | None = None
    model_version: str | None = None


class SectionEvidence(BaseModel):
    """Extracted PE section evidence item."""

    model_config = ConfigDict(extra="forbid")

    name: str
    raw_offset: int
    raw_size: int
    virtual_size: int
    entropy: float | None
    readable: bool
    writable: bool
    executable: bool


class ImportEvidence(BaseModel):
    """Extracted PE normal-import entry."""

    model_config = ConfigDict(extra="forbid")

    dll_name: str
    function_name: str | None
    ordinal: int | None
    category: str


class AnalystNoteOut(BaseModel):
    """Serialized analyst note."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: int
    analysis_id: int
    content: str
    created_at: datetime
    updated_at: datetime


class _ValidatedNoteContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str

    @field_validator("content", mode="before")
    @classmethod
    def _validate_and_trim(cls, value: Any) -> str:
        if not isinstance(value, str):
            # Pydantic v2 converts ValueError (not TypeError) into HTTP 422 ValidationError.
            raise ValueError("Note content must be a string.")  # noqa: TRY004
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Note content must not be empty.")
        if len(trimmed) > 2000:
            raise ValueError("Note content must be at most 2000 characters.")
        return trimmed


class AnalystNoteCreate(_ValidatedNoteContent):
    """Request payload for creating an analyst note."""


class AnalystNoteUpdate(_ValidatedNoteContent):
    """Request payload for updating an analyst note."""


class AnalysisSummary(BaseModel):
    """Summary item for paginated analysis history."""

    model_config = ConfigDict(extra="forbid")

    id: int
    sample: SampleInfo
    status: str
    prediction: PredictionInfo
    created_at: datetime
    duration_ms: float


class AnalysisListResponse(BaseModel):
    """Paginated list of analysis summaries."""

    model_config = ConfigDict(extra="forbid")

    items: list[AnalysisSummary]
    total: int
    limit: int
    offset: int


class AnalysisDetailResponse(BaseModel):
    """Full persisted static-analysis result matching docs/api_contract.md."""

    model_config = ConfigDict(extra="forbid")

    id: int
    status: str
    sample: SampleInfo
    duplicate: bool
    headers: dict[str, Any]
    sections: list[SectionEvidence]
    imports: list[ImportEvidence]
    feature_schema_version: str
    feature_vector: dict[str, int | float]
    prediction: PredictionInfo
    image_available: bool
    duration_ms: float
    created_at: datetime
    notes: list[AnalystNoteOut]
    limitations: list[str]


def _build_prediction_info(analysis: Analysis) -> PredictionInfo:
    model_version_str: str | None = None
    if analysis.model_version is not None:
        model_version_str = f"{analysis.model_version.name}:{analysis.model_version.version}"
    return PredictionInfo(
        status=analysis.prediction_status,  # type: ignore[arg-type]
        verdict=analysis.verdict,  # type: ignore[arg-type]
        ransomware_score=analysis.ransomware_score,
        model_version=model_version_str,
    )


def _build_sample_info(analysis: Analysis) -> SampleInfo:
    return SampleInfo(
        id=analysis.sample.id,
        sha256=analysis.sample.sha256,
        filename=analysis.filename,
        file_size=analysis.sample.file_size,
        architecture=analysis.sample.architecture,
    )


def build_analysis_summary(analysis: Analysis) -> AnalysisSummary:
    """Convert an Analysis ORM row into an AnalysisSummary schema."""
    return AnalysisSummary(
        id=analysis.id,
        sample=_build_sample_info(analysis),
        status=analysis.status,
        prediction=_build_prediction_info(analysis),
        created_at=analysis.created_at,
        duration_ms=analysis.duration_ms,
    )


def build_analysis_detail_response(
    analysis: Analysis,
    *,
    duplicate: bool,
) -> AnalysisDetailResponse:
    """Convert an Analysis ORM row into the documented full AnalysisDetailResponse."""
    sorted_notes = sorted(analysis.notes, key=lambda n: (n.created_at, n.id))
    return AnalysisDetailResponse(
        id=analysis.id,
        status=analysis.status,
        sample=_build_sample_info(analysis),
        duplicate=duplicate,
        headers=analysis.headers,
        sections=[SectionEvidence(**sec) for sec in analysis.sections],
        imports=[ImportEvidence(**imp) for imp in analysis.imports],
        feature_schema_version=analysis.feature_schema_version,
        feature_vector=analysis.feature_vector,
        prediction=_build_prediction_info(analysis),
        image_available=analysis.image_png is not None,
        duration_ms=analysis.duration_ms,
        created_at=analysis.created_at,
        notes=[AnalystNoteOut.model_validate(note) for note in sorted_notes],
        limitations=list(STATIC_ANALYSIS_LIMITATIONS),
    )
