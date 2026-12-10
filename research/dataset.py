"""Numerical pe-v1 dataset validation, leakage checks, and provenance fingerprinting."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pandas as pd

from backend.modules.pe_extractor import (
    CATEGORY_MAP_VERSION,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
)

VALID_PARTITIONS: tuple[str, ...] = ("train", "val", "test")
METADATA_COLUMNS: frozenset[str] = frozenset(
    {
        "sample_id",
        "sha256",
        "group_id",
        "partition",
        "label",
        "filename",
        "source_id",
        "family_name",
    }
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class DatasetValidationError(ValueError):
    """Raised when a numerical dataset violates schema, type, or leakage rules."""


@dataclass(frozen=True, slots=True)
class ValidatedDataset:
    """Validated numerical matrices, separated metadata, and dataset fingerprint."""

    X_train: np.ndarray
    y_train: np.ndarray
    X_val: np.ndarray
    y_val: np.ndarray
    X_test: np.ndarray
    y_test: np.ndarray
    feature_names: tuple[str, ...]
    feature_schema_version: str
    category_map_version: str
    partition_counts: dict[str, int]
    dataset_fingerprint: str
    metadata_df: pd.DataFrame


def _validate_nonempty_string_series(series: pd.Series, column_name: str) -> None:
    if series.isna().any():
        raise DatasetValidationError(f"Metadata column '{column_name}' must not contain nulls.")
    for val in series.tolist():
        if not isinstance(val, str) or not val.strip():
            raise DatasetValidationError(
                f"Metadata column '{column_name}' must contain non-blank strings."
            )


def _validate_sha256_series(series: pd.Series) -> None:
    _validate_nonempty_string_series(series, "sha256")
    for val in series.tolist():
        if not _SHA256_RE.match(val):
            raise DatasetValidationError(
                "Metadata column 'sha256' must contain canonical 64 lowercase hex digests."
            )


def _validate_partition_cross_checks(df: pd.DataFrame) -> None:
    """Verify canonical identity validity, zero cross-partition leakage, and label consistency."""
    if "sha256" in df.columns:
        _validate_sha256_series(df["sha256"])

    if "sample_id" in df.columns:
        _validate_nonempty_string_series(df["sample_id"], "sample_id")

    for id_col in ("sha256", "sample_id"):
        if id_col not in df.columns:
            continue

        label_nunique = df.groupby(id_col, sort=False)["label"].nunique()
        conflicting = label_nunique[label_nunique > 1]
        if not conflicting.empty:
            raise DatasetValidationError(
                f"Conflicting labels detected for identical '{id_col}': "
                f"{list(conflicting.index[:5])}."
            )

        part_nunique = df.groupby(id_col, sort=False)["partition"].nunique()
        overlapping = part_nunique[part_nunique > 1]
        if not overlapping.empty:
            raise DatasetValidationError(
                f"Cross-partition sample leakage detected on '{id_col}': "
                f"{list(overlapping.index[:5])}."
            )

    if "group_id" in df.columns:
        _validate_nonempty_string_series(df["group_id"], "group_id")
        group_parts = df.groupby("group_id", sort=False)["partition"].nunique()
        overlapping_groups = group_parts[group_parts > 1]
        if not overlapping_groups.empty:
            raise DatasetValidationError(
                f"Cross-partition group leakage detected on 'group_id': "
                f"{list(overlapping_groups.index[:5])}."
            )


def _is_complex_dtype(series: pd.Series) -> bool:
    return isinstance(series.dtype, np.dtype) and np.issubdtype(
        series.dtype, np.complexfloating
    )


def _validate_labels(series: pd.Series) -> np.ndarray:
    if series.isna().any():
        raise DatasetValidationError("Target 'label' column must not contain missing values.")
    if pd.api.types.is_bool_dtype(series):
        raise DatasetValidationError("Target 'label' column must contain integers 0 or 1, not bool.")
    if _is_complex_dtype(series):
        raise DatasetValidationError("Target 'label' column must not contain complex numbers.")

    # Explicitly reject booleans or complex values mixed inside an object-dtype Series.
    for raw_val in series.tolist():
        if isinstance(raw_val, (bool, np.bool_, complex, np.complexfloating)):
            raise DatasetValidationError(
                "Target 'label' column must contain integer 0 or 1 (no booleans or complex values)."
            )

    numeric_labels = pd.to_numeric(series, errors="coerce")
    if numeric_labels.isna().any():
        raise DatasetValidationError("Target 'label' column contains non-numeric values.")

    values = numeric_labels.to_numpy()
    if not np.all(np.isfinite(values)):
        raise DatasetValidationError("Target 'label' column contains non-finite values.")
    if not np.all(np.isin(values, (0, 1))):
        raise DatasetValidationError("Target 'label' column must only contain binary values 0 and 1.")
    if not np.all(values == np.floor(values)):
        raise DatasetValidationError("Target 'label' column must contain integer values 0 or 1.")
    return values.astype(np.int64)


def _validate_feature_column(col_series: pd.Series, col_name: str) -> np.ndarray:
    if pd.api.types.is_bool_dtype(col_series):
        raise DatasetValidationError(f"Feature column '{col_name}' must be numerical (non-bool).")
    if _is_complex_dtype(col_series):
        raise DatasetValidationError(
            f"Feature column '{col_name}' must not contain complex numbers."
        )
    if col_series.dtype == object:
        for raw_val in col_series.tolist():
            if isinstance(raw_val, (bool, np.bool_, complex, np.complexfloating)):
                raise DatasetValidationError(
                    f"Feature column '{col_name}' must not contain booleans or complex values."
                )
        if not pd.api.types.is_numeric_dtype(col_series):
            raise DatasetValidationError(
                f"Feature column '{col_name}' must be numerical (non-object)."
            )

    if not pd.api.types.is_numeric_dtype(col_series):
        raise DatasetValidationError(f"Feature column '{col_name}' must be numerical.")

    arr = col_series.to_numpy(dtype=np.float64)
    if not np.all(np.isfinite(arr)):
        raise DatasetValidationError(f"Feature column '{col_name}' contains NaN or infinite values.")
    return arr


def compute_dataset_fingerprint(
    df: pd.DataFrame,
    *,
    x_all: np.ndarray,
    y_all: np.ndarray,
    feature_schema_version: str,
    category_map_version: str,
    partition_counts: dict[str, int],
) -> str:
    """Compute a deterministic SHA-256 fingerprint over schema, partitions, identities, and rows.

    Covers feature_schema_version, category_map_version, exact FEATURE_NAMES,
    partition counts, and sorted per-row canonical digests of (partition, label,
    sha256/sample_id/group_id, exact float64 feature bytes).
    """
    sha256_vals = df["sha256"].tolist() if "sha256" in df.columns else [""] * len(df)
    sample_id_vals = df["sample_id"].tolist() if "sample_id" in df.columns else [""] * len(df)
    group_id_vals = df["group_id"].tolist() if "group_id" in df.columns else [""] * len(df)
    part_vals = df["partition"].tolist()

    row_digests: list[str] = []
    for idx in range(len(df)):
        row_hash = hashlib.sha256()
        meta_prefix = json.dumps(
            [
                part_vals[idx],
                int(y_all[idx]),
                sha256_vals[idx],
                sample_id_vals[idx],
                group_id_vals[idx],
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        row_hash.update(meta_prefix)
        row_hash.update(np.ascontiguousarray(x_all[idx], dtype="<f8").tobytes())
        row_digests.append(row_hash.hexdigest())

    row_digests.sort()
    overall = hashlib.sha256()
    header = json.dumps(
        {
            "feature_schema_version": feature_schema_version,
            "category_map_version": category_map_version,
            "feature_names": list(FEATURE_NAMES),
            "partition_counts": partition_counts,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    overall.update(header)
    for digest in row_digests:
        overall.update(digest.encode("ascii"))
    return overall.hexdigest()


def validate_numerical_dataset(
    df: pd.DataFrame,
    *,
    feature_schema_version: str = FEATURE_SCHEMA_VERSION,
    category_map_version: str = CATEGORY_MAP_VERSION,
    require_all_partitions: bool = True,
    dataset_kind: Literal["synthetic", "genuine"] = "synthetic",
) -> ValidatedDataset:
    """Validate a numerical dataset DataFrame and return partition-split arrays."""
    if feature_schema_version != FEATURE_SCHEMA_VERSION:
        raise DatasetValidationError(
            f"Unsupported feature_schema_version '{feature_schema_version}'; "
            f"expected '{FEATURE_SCHEMA_VERSION}'."
        )
    if category_map_version != CATEGORY_MAP_VERSION:
        raise DatasetValidationError(
            f"Unsupported category_map_version '{category_map_version}'; "
            f"expected '{CATEGORY_MAP_VERSION}'."
        )

    if not isinstance(df, pd.DataFrame) or df.empty:
        raise DatasetValidationError("Dataset must be a non-empty DataFrame.")

    if df.columns.has_duplicates:
        dupes = list(df.columns[df.columns.duplicated()].unique())
        raise DatasetValidationError(f"Duplicate columns detected: {dupes}.")

    required_meta = {"partition", "label"}
    if dataset_kind == "genuine":
        required_meta.add("sha256")
    missing_meta = required_meta - set(df.columns)
    if missing_meta:
        raise DatasetValidationError(f"Missing required metadata columns: {sorted(missing_meta)}.")

    # Feature columns are all non-metadata columns and must match FEATURE_NAMES in exact order.
    feature_cols = [col for col in df.columns if col not in METADATA_COLUMNS]
    expected_cols = list(FEATURE_NAMES)
    if feature_cols != expected_cols:
        missing_feats = [c for c in expected_cols if c not in feature_cols]
        extra_feats = [c for c in feature_cols if c not in expected_cols]
        if missing_feats:
            raise DatasetValidationError(f"Missing pe-v1 feature columns: {missing_feats}.")
        if extra_feats:
            raise DatasetValidationError(f"Unexpected non-schema feature columns: {extra_feats}.")
        raise DatasetValidationError(
            "Feature columns are out of order; exact pe-v1 ordering is required."
        )

    feature_arrays = [_validate_feature_column(df[col], col) for col in expected_cols]
    x_all = np.column_stack(feature_arrays).astype(np.float64)

    partitions = df["partition"]
    if partitions.isna().any():
        raise DatasetValidationError("Metadata column 'partition' must not contain nulls.")
    for part_val in partitions.tolist():
        if not isinstance(part_val, str) or part_val not in VALID_PARTITIONS:
            raise DatasetValidationError(
                f"Unsupported partition value {part_val!r}; expected {VALID_PARTITIONS}."
            )

    y_all = _validate_labels(df["label"])
    _validate_partition_cross_checks(df)

    present_meta_cols = [c for c in df.columns if c in METADATA_COLUMNS]
    metadata_df = df[present_meta_cols].copy()

    splits: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    counts: dict[str, int] = {}
    for part in VALID_PARTITIONS:
        mask = (partitions == part).to_numpy()
        count = int(mask.sum())
        counts[part] = count
        if require_all_partitions and count == 0:
            raise DatasetValidationError(f"Required partition '{part}' is empty.")
        splits[part] = (x_all[mask], y_all[mask])

    fingerprint = compute_dataset_fingerprint(
        df,
        x_all=x_all,
        y_all=y_all,
        feature_schema_version=feature_schema_version,
        category_map_version=category_map_version,
        partition_counts=counts,
    )

    return ValidatedDataset(
        X_train=splits["train"][0],
        y_train=splits["train"][1],
        X_val=splits["val"][0],
        y_val=splits["val"][1],
        X_test=splits["test"][0],
        y_test=splits["test"][1],
        feature_names=FEATURE_NAMES,
        feature_schema_version=feature_schema_version,
        category_map_version=category_map_version,
        partition_counts=counts,
        dataset_fingerprint=fingerprint,
        metadata_df=metadata_df,
    )


def load_dataset_records(
    records: Sequence[Mapping[str, Any]],
    *,
    feature_schema_version: str = FEATURE_SCHEMA_VERSION,
    category_map_version: str = CATEGORY_MAP_VERSION,
    require_all_partitions: bool = True,
    dataset_kind: Literal["synthetic", "genuine"] = "synthetic",
) -> ValidatedDataset:
    """Build and validate a numerical dataset from row dictionaries."""
    if not records:
        raise DatasetValidationError("Dataset records sequence must not be empty.")
    df = pd.DataFrame.from_records(records)
    return validate_numerical_dataset(
        df,
        feature_schema_version=feature_schema_version,
        category_map_version=category_map_version,
        require_all_partitions=require_all_partitions,
        dataset_kind=dataset_kind,
    )


def load_dataset_csv(
    csv_path: Path,
    *,
    feature_schema_version: str = FEATURE_SCHEMA_VERSION,
    category_map_version: str = CATEGORY_MAP_VERSION,
    require_all_partitions: bool = True,
    dataset_kind: Literal["synthetic", "genuine"] = "synthetic",
) -> ValidatedDataset:
    """Load a CSV numerical dataset and validate schema, types, and leakage rules."""
    if not csv_path.is_file():
        raise DatasetValidationError(f"Dataset CSV file not found: {csv_path}.")
    df = pd.read_csv(csv_path)
    return validate_numerical_dataset(
        df,
        feature_schema_version=feature_schema_version,
        category_map_version=category_map_version,
        require_all_partitions=require_all_partitions,
        dataset_kind=dataset_kind,
    )
