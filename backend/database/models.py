"""SQLAlchemy ORM models for Schrödinger's Detector."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Store timestamps in UTC and always return timezone-aware UTC datetimes."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self, value: datetime | None, dialect: Dialect
    ) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def process_result_value(
        self, value: datetime | None, dialect: Dialect
    ) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class Base(DeclarativeBase):
    """Declarative base for all database models."""


class Sample(Base):
    """Unique PE sample identity keyed by lowercase SHA-256."""

    __tablename__ = "samples"
    __table_args__ = (
        CheckConstraint(
            "length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_samples_sha256_hex",
        ),
        CheckConstraint("file_size >= 0", name="ck_samples_file_size_nonnegative"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    architecture: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )

    # Do not cascade-delete analyses when deleting a sample; FK RESTRICT enforces
    # that sample identities can only be deleted when no analyses reference them.
    analyses: Mapped[list[Analysis]] = relationship(
        "Analysis", back_populates="sample", passive_deletes="all"
    )


class ModelVersion(Base):
    """Trusted ML model version metadata."""

    __tablename__ = "model_versions"
    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_model_versions_name_version"),
        CheckConstraint(
            "length(artifact_sha256) = 64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_model_versions_artifact_sha256_hex",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    analyses: Mapped[list[Analysis]] = relationship(
        "Analysis", back_populates="model_version", passive_deletes="all"
    )


class Analysis(Base):
    """Static analysis record, extracted evidence, derived image, and optional prediction."""

    __tablename__ = "analyses"
    __table_args__ = (
        Index("ix_analyses_sample_id", "sample_id"),
        Index("ix_analyses_created_at", "created_at"),
        CheckConstraint("status IN ('complete')", name="ck_analyses_status"),
        CheckConstraint(
            "prediction_status IN ('not_evaluated', 'complete', 'error')",
            name="ck_analyses_prediction_status",
        ),
        CheckConstraint(
            "verdict IS NULL OR verdict IN ('benign', 'ransomware')",
            name="ck_analyses_verdict",
        ),
        CheckConstraint(
            "ransomware_score IS NULL OR (ransomware_score >= 0.0 AND ransomware_score <= 1.0)",
            name="ck_analyses_score_range",
        ),
        CheckConstraint(
            "(prediction_status = 'complete' AND verdict IS NOT NULL "
            "AND ransomware_score IS NOT NULL AND model_id IS NOT NULL) "
            "OR (prediction_status IN ('not_evaluated', 'error') "
            "AND verdict IS NULL AND ransomware_score IS NULL)",
            name="ck_analyses_prediction_consistency",
        ),
        CheckConstraint("duration_ms >= 0.0", name="ck_analyses_duration_nonnegative"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sample_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("samples.id", ondelete="RESTRICT"), nullable=False
    )
    model_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("model_versions.id", ondelete="RESTRICT"), nullable=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    prediction_status: Mapped[str] = mapped_column(String(32), nullable=False)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ransomware_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    headers: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    sections: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    imports: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    feature_vector: Mapped[dict[str, float | int]] = mapped_column(JSON, nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    image_png: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )

    sample: Mapped[Sample] = relationship("Sample", back_populates="analyses")
    model_version: Mapped[ModelVersion | None] = relationship(
        "ModelVersion", back_populates="analyses"
    )
    notes: Mapped[list[AnalystNote]] = relationship(
        "AnalystNote",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class AnalystNote(Base):
    """Analyst annotation attached to a specific analysis record."""

    __tablename__ = "analyst_notes"
    __table_args__ = (Index("ix_analyst_notes_analysis_id", "analysis_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now, onupdate=utc_now
    )

    analysis: Mapped[Analysis] = relationship("Analysis", back_populates="notes")
