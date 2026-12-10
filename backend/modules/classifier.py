"""Safe LightGBM model metadata validation, loading, and numerical inference.

Production model activation remains disabled in Checkpoint 6B. Models loaded
for verification must use LightGBM's native text format (never pickle).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import lightgbm as lgb
import numpy as np
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.modules.pe_extractor import (
    CATEGORY_MAP_VERSION,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
)

EXPECTED_ARTIFACT_FORMAT = "lightgbm_text"
EXPECTED_EXTRACTOR_VERSION = f"backend.modules.pe_extractor:{FEATURE_SCHEMA_VERSION}"
MAX_MODEL_ARTIFACT_BYTES = 50 * 1024 * 1024  # 50 MiB upper bound for native text model
MAX_METADATA_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB upper bound for metadata JSON
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ClassifierError(Exception):
    """Base structured error raised by classifier validation or inference."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ModelNotLoadedError(ClassifierError):
    """Raised when a requested model artifact or metadata file is missing."""


class ModelIntegrityError(ClassifierError):
    """Raised when artifact size, hash, format, or trust checks fail."""


class ModelSchemaError(ClassifierError):
    """Raised when feature schema, feature order, or category map is incompatible."""


class FeatureValidationError(ClassifierError):
    """Raised when inference input features are missing, extra, unordered, or non-finite."""


class InferenceError(ClassifierError):
    """Raised when LightGBM inference fails or produces invalid output."""


class ModelArtifactMetadata(BaseModel):
    """Validated provenance and compatibility metadata for a LightGBM text artifact."""

    model_config = ConfigDict(extra="forbid")

    model_name: str = Field(min_length=1, max_length=128)
    model_version: str = Field(min_length=1, max_length=64)
    artifact_format: Literal["lightgbm_text"] = EXPECTED_ARTIFACT_FORMAT
    artifact_sha256: str
    feature_schema_version: str = Field(min_length=1)
    feature_names: tuple[str, ...]
    category_map_version: str = Field(min_length=1)
    extractor_version: str = Field(min_length=1)
    dataset_provenance: str = Field(min_length=1)
    split_manifest_id: str = Field(min_length=1)
    dataset_fingerprint: str
    training_config: dict[str, Any]
    random_seed: int
    decision_threshold: float
    validation_objective: str = Field(min_length=1)
    validation_metrics: dict[str, Any]
    package_versions: dict[str, str]
    trained_at: datetime
    is_synthetic: bool
    training_mode: Literal["synthetic_verification", "genuine_ransomware_research"]

    @field_validator("artifact_sha256", "dataset_fingerprint")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("Digest field must be 64 lowercase hexadecimal characters.")
        return value

    @field_validator("decision_threshold")
    @classmethod
    def _validate_threshold(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0.0 or value >= 1.0:
            raise ValueError("decision_threshold must be finite and strictly between 0 and 1.")
        return value

    @field_validator("trained_at")
    @classmethod
    def _validate_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("trained_at must include explicit UTC timezone information.")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _validate_synthetic_designation(self) -> ModelArtifactMetadata:
        if self.is_synthetic and self.training_mode != "synthetic_verification":
            raise ValueError(
                "Synthetic artifacts must declare training_mode='synthetic_verification'."
            )
        if not self.is_synthetic and self.training_mode != "genuine_ransomware_research":
            raise ValueError(
                "Genuine artifacts must declare training_mode='genuine_ransomware_research'."
            )
        return self


@dataclass(frozen=True, slots=True)
class TrustedModelApproval:
    """Independently supplied trust record binding model and metadata digests."""

    expected_artifact_sha256: str
    expected_metadata_sha256: str
    expected_extractor_version: str = EXPECTED_EXTRACTOR_VERSION
    allow_synthetic: bool = False


@dataclass(frozen=True, slots=True)
class ClassificationResult:
    """Binary classification output from a validated LightGBM model."""

    verdict: Literal["benign", "ransomware"]
    ransomware_score: float
    model_name: str
    model_version: str
    artifact_sha256: str
    is_synthetic: bool


def is_production_inference_enabled() -> bool:
    """Production classifier activation remains explicitly disabled in Checkpoint 6B."""
    return False


def _read_bounded_bytes(file_path: Path, *, max_bytes: int, missing_code: str, label: str) -> bytes:
    if not file_path.is_file():
        raise ModelNotLoadedError(missing_code, f"{label} file not found.")

    stat_size = file_path.stat().st_size
    if stat_size <= 0 or stat_size > max_bytes:
        raise ModelIntegrityError(
            "MODEL_SIZE_INVALID",
            f"{label} size is empty or exceeds maximum bound of {max_bytes} bytes.",
        )

    # Read at most max_bytes + 1 so a file growing after stat() cannot cause unbounded allocation.
    with file_path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) == 0 or len(raw) > max_bytes:
        raise ModelIntegrityError(
            "MODEL_SIZE_INVALID",
            f"{label} read length is empty or exceeds maximum bound of {max_bytes} bytes.",
        )
    return raw


def compute_file_sha256(file_path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a bounded local file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_and_validate_metadata_bytes(
    metadata_bytes: bytes,
    *,
    expected_extractor_version: str = EXPECTED_EXTRACTOR_VERSION,
) -> tuple[ModelArtifactMetadata, str]:
    """Validate companion artifact metadata bytes and return (metadata, sha256)."""
    metadata_sha256 = hashlib.sha256(metadata_bytes).hexdigest()
    try:
        payload = json.loads(metadata_bytes.decode("utf-8"))
        metadata = ModelArtifactMetadata.model_validate(payload)
    except Exception as exc:
        raise ModelIntegrityError(
            "MODEL_METADATA_INVALID",
            f"Model metadata failed schema validation: {exc}",
        ) from exc

    if metadata.feature_schema_version != FEATURE_SCHEMA_VERSION:
        raise ModelSchemaError(
            "FEATURE_SCHEMA_MISMATCH",
            f"Expected feature schema '{FEATURE_SCHEMA_VERSION}', "
            f"got '{metadata.feature_schema_version}'.",
        )
    if metadata.category_map_version != CATEGORY_MAP_VERSION:
        raise ModelSchemaError(
            "CATEGORY_MAP_MISMATCH",
            f"Expected category map '{CATEGORY_MAP_VERSION}', "
            f"got '{metadata.category_map_version}'.",
        )
    if metadata.feature_names != FEATURE_NAMES:
        raise ModelSchemaError(
            "FEATURE_ORDER_MISMATCH",
            "Artifact metadata feature_names do not match exact pe-v1 ordering.",
        )
    if metadata.extractor_version != expected_extractor_version:
        raise ModelSchemaError(
            "EXTRACTOR_VERSION_MISMATCH",
            f"Expected extractor_version '{expected_extractor_version}', "
            f"got '{metadata.extractor_version}'.",
        )
    return metadata, metadata_sha256


def load_and_validate_metadata(
    metadata_path: Path,
    *,
    expected_extractor_version: str = EXPECTED_EXTRACTOR_VERSION,
) -> ModelArtifactMetadata:
    """Read bounded metadata bytes and validate companion artifact metadata JSON."""
    raw_bytes = _read_bounded_bytes(
        metadata_path,
        max_bytes=MAX_METADATA_FILE_BYTES,
        missing_code="MODEL_METADATA_MISSING",
        label="Model metadata",
    )
    metadata, _ = parse_and_validate_metadata_bytes(
        raw_bytes,
        expected_extractor_version=expected_extractor_version,
    )
    return metadata


def validate_feature_vector(feature_vector: Mapping[str, int | float]) -> np.ndarray:
    """Validate an inference feature mapping and convert to shape (1, 24) float64."""
    if not isinstance(feature_vector, Mapping):
        raise FeatureValidationError(
            "INVALID_FEATURES", "Feature vector must be a mapping."
        )

    if tuple(feature_vector.keys()) != FEATURE_NAMES:
        raise FeatureValidationError(
            "FEATURE_ORDER_MISMATCH",
            "Input feature vector keys do not match exact pe-v1 ordering.",
        )

    values: list[float] = []
    for name in FEATURE_NAMES:
        val = feature_vector[name]
        if isinstance(val, (bool, np.bool_)) or not isinstance(
            val, (int, float, np.integer, np.floating)
        ):
            raise FeatureValidationError(
                "INVALID_FEATURE_VALUE",
                f"Feature '{name}' must be a finite int or float.",
            )
        fval = float(val)
        if not math.isfinite(fval):
            raise FeatureValidationError(
                "NON_FINITE_FEATURE",
                f"Feature '{name}' must be finite.",
            )
        values.append(fval)

    return np.asarray([values], dtype=np.float64)


class LightGBMClassifier:
    """Validated native LightGBM binary classifier wrapper."""

    def __init__(
        self,
        *,
        booster: lgb.Booster,
        metadata: ModelArtifactMetadata,
        metadata_sha256: str,
        model_path: Path,
    ) -> None:
        self.booster = booster
        self.metadata = metadata
        self.metadata_sha256 = metadata_sha256
        self.model_path = model_path

    def predict_scores(self, feature_matrix: np.ndarray) -> np.ndarray:
        """Run LightGBM inference on a validated (N, 24) matrix and validate outputs."""
        if feature_matrix.ndim != 2 or feature_matrix.shape[1] != len(FEATURE_NAMES):
            raise FeatureValidationError(
                "INVALID_FEATURE_MATRIX",
                f"Expected 2D matrix with {len(FEATURE_NAMES)} columns.",
            )
        expected_rows = int(feature_matrix.shape[0])
        if expected_rows <= 0:
            raise FeatureValidationError(
                "EMPTY_FEATURE_MATRIX", "Feature matrix must contain at least one row."
            )

        try:
            raw_preds = self.booster.predict(feature_matrix)
            scores = np.asarray(raw_preds, dtype=np.float64)
        except Exception as exc:
            raise InferenceError("INFERENCE_FAILED", "LightGBM prediction failed.") from exc

        if scores.ndim != 1 or len(scores) != expected_rows:
            raise InferenceError(
                "INVALID_PREDICTION_SHAPE",
                f"Expected {expected_rows} 1D scores, got shape {scores.shape}.",
            )
        if not np.all(np.isfinite(scores)) or np.any(scores < 0.0) or np.any(scores > 1.0):
            raise InferenceError(
                "INVALID_PREDICTION_SCORE",
                "Model returned non-finite or out-of-range scores.",
            )
        return scores

    def predict_score(self, feature_vector: Mapping[str, int | float]) -> float:
        """Validate input features and return raw binary classification score in [0, 1]."""
        matrix = validate_feature_vector(feature_vector)
        scores = self.predict_scores(matrix)
        return float(scores[0])

    def classify(self, feature_vector: Mapping[str, int | float]) -> ClassificationResult:
        """Predict raw score and apply the validated decision threshold."""
        score = self.predict_score(feature_vector)
        verdict: Literal["benign", "ransomware"] = (
            "ransomware" if score >= self.metadata.decision_threshold else "benign"
        )
        return ClassificationResult(
            verdict=verdict,
            ransomware_score=score,
            model_name=self.metadata.model_name,
            model_version=self.metadata.model_version,
            artifact_sha256=self.metadata.artifact_sha256,
            is_synthetic=self.metadata.is_synthetic,
        )

    def to_model_version_dict(self) -> dict[str, Any]:
        """Return metadata shaped for persistence in the ModelVersion ORM table."""
        return {
            "name": self.metadata.model_name,
            "version": self.metadata.model_version,
            "artifact_sha256": self.metadata.artifact_sha256,
            "feature_schema_version": self.metadata.feature_schema_version,
            "metrics": self.metadata.validation_metrics,
        }


def load_classifier(
    *,
    model_path: Path,
    metadata_path: Path,
    trusted_approval: TrustedModelApproval | None = None,
    expected_artifact_sha256: str | None = None,
    expected_metadata_sha256: str | None = None,
    allow_synthetic: bool = False,
    production_approved: bool = False,
) -> LightGBMClassifier:
    """Safely validate and load a native LightGBM text model from hashed bytes.

    Production loading (``production_approved=True``) requires an independent
    ``TrustedModelApproval`` (or both ``expected_artifact_sha256`` and
    ``expected_metadata_sha256``) and rejects synthetic test artifacts.
    """
    eff_artifact_sha = (
        trusted_approval.expected_artifact_sha256
        if trusted_approval is not None
        else expected_artifact_sha256
    )
    eff_metadata_sha = (
        trusted_approval.expected_metadata_sha256
        if trusted_approval is not None
        else expected_metadata_sha256
    )
    eff_extractor = (
        trusted_approval.expected_extractor_version
        if trusted_approval is not None
        else EXPECTED_EXTRACTOR_VERSION
    )
    eff_allow_synthetic = (
        trusted_approval.allow_synthetic if trusted_approval is not None else allow_synthetic
    )

    model_bytes = _read_bounded_bytes(
        model_path,
        max_bytes=MAX_MODEL_ARTIFACT_BYTES,
        missing_code="MODEL_NOT_FOUND",
        label="Model artifact",
    )
    metadata_bytes = _read_bounded_bytes(
        metadata_path,
        max_bytes=MAX_METADATA_FILE_BYTES,
        missing_code="MODEL_METADATA_MISSING",
        label="Model metadata",
    )

    metadata, actual_metadata_sha256 = parse_and_validate_metadata_bytes(
        metadata_bytes,
        expected_extractor_version=eff_extractor,
    )

    if metadata.is_synthetic and not eff_allow_synthetic:
        raise ModelIntegrityError(
            "SYNTHETIC_MODEL_PROHIBITED",
            "Synthetic verification models cannot be activated as production classifiers.",
        )

    if production_approved:
        if metadata.is_synthetic:
            raise ModelIntegrityError(
                "SYNTHETIC_MODEL_PROHIBITED",
                "Synthetic verification models are prohibited in production mode.",
            )
        if not eff_artifact_sha or not eff_metadata_sha:
            raise ModelIntegrityError(
                "TRUSTED_APPROVAL_REQUIRED",
                "Production loading requires independently trusted artifact and metadata SHA-256 digests.",
            )

    if eff_metadata_sha is not None and actual_metadata_sha256 != eff_metadata_sha:
        raise ModelIntegrityError(
            "UNTRUSTED_METADATA_HASH",
            "Companion metadata SHA-256 does not match independently approved digest.",
        )

    actual_artifact_sha256 = hashlib.sha256(model_bytes).hexdigest()
    if actual_artifact_sha256 != metadata.artifact_sha256:
        raise ModelIntegrityError(
            "ARTIFACT_HASH_MISMATCH",
            "Model artifact SHA-256 does not match companion metadata.",
        )
    if eff_artifact_sha is not None and actual_artifact_sha256 != eff_artifact_sha:
        raise ModelIntegrityError(
            "UNTRUSTED_ARTIFACT_HASH",
            "Model artifact SHA-256 does not match independently approved digest.",
        )

    try:
        model_str = model_bytes.decode("utf-8")
        booster = lgb.Booster(model_str=model_str)
    except Exception as exc:
        raise ModelIntegrityError(
            "MODEL_LOAD_FAILED",
            "Failed to load native LightGBM model artifact.",
        ) from exc

    if booster.num_feature() != len(FEATURE_NAMES):
        raise ModelSchemaError(
            "MODEL_FEATURE_COUNT_MISMATCH",
            f"Expected {len(FEATURE_NAMES)} features, model has {booster.num_feature()}.",
        )

    if tuple(booster.feature_name()) != FEATURE_NAMES:
        raise ModelSchemaError(
            "MODEL_FEATURE_NAMES_MISMATCH",
            "Loaded LightGBM booster feature names do not match pe-v1 ordering.",
        )

    objective = str(booster.params.get("objective", "")).lower()
    if "binary" not in objective and "objective=binary" not in model_str.lower():
        raise ModelSchemaError(
            "UNSUPPORTED_OBJECTIVE",
            "Loaded LightGBM model does not use a binary classification objective.",
        )

    return LightGBMClassifier(
        booster=booster,
        metadata=metadata,
        metadata_sha256=actual_metadata_sha256,
        model_path=model_path,
    )
