"""Reproducible LightGBM binary training infrastructure on validated pe-v1 datasets."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import lightgbm as lgb
import numpy as np
import pandas as pd
import sklearn
from pydantic import BaseModel, ConfigDict, Field

from backend.config import get_settings
from backend.modules.classifier import (
    EXPECTED_ARTIFACT_FORMAT,
    EXPECTED_EXTRACTOR_VERSION,
    ModelArtifactMetadata,
    compute_file_sha256,
)
from backend.modules.pe_extractor import (
    CATEGORY_MAP_VERSION,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
)
from research.dataset import ValidatedDataset

MAX_SAFE_TEST_THREADS = 2


class TrainingConfig(BaseModel):
    """Reproducible LightGBM training configuration with bounded CPU threads."""

    model_config = ConfigDict(extra="forbid")

    model_name: str = Field(default="lightgbm", min_length=1, max_length=128)
    model_version: str = Field(default="0.1.0-synthetic", min_length=1, max_length=64)
    random_seed: int = 42
    n_jobs: int = Field(default=2, ge=1, le=MAX_SAFE_TEST_THREADS)
    n_estimators: int = Field(default=25, ge=1, le=500)
    learning_rate: float = Field(default=0.1, gt=0.0, le=1.0)
    num_leaves: int = Field(default=15, ge=2, le=128)
    min_child_samples: int = Field(default=5, ge=1)
    imbalance_strategy: Literal["scale_pos_weight", "is_unbalance", "none"] = (
        "scale_pos_weight"
    )
    threshold_objective: Literal["f1", "youden_j"] = "f1"
    is_synthetic: bool = True
    dataset_provenance: str = Field(
        default="synthetic_verification_only", min_length=1
    )
    split_manifest_id: str = Field(default="synthetic-manifest-v1", min_length=1)


@dataclass(frozen=True, slots=True)
class TrainingResult:
    """Outputs of a training run: artifact paths and validated metadata."""

    model_path: Path
    metadata_path: Path
    metadata: ModelArtifactMetadata


def _confusion_metrics(
    *, tp: int, fp: int, fn: int, tn: int
) -> dict[str, float | int | None]:
    total = tp + fp + fn + tn
    accuracy = float((tp + tn) / total)
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else None
    f1_denom = 2 * tp + fp + fn
    f1 = (2.0 * tp / f1_denom) if f1_denom > 0 else None
    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def _objective_from_counts(
    *,
    tp: int,
    fp: int,
    fn: int,
    tn: int,
    objective: Literal["f1", "youden_j"],
) -> float:
    if objective == "f1":
        denom = 2 * tp + fp + fn
        return (2.0 * tp / denom) if denom > 0 else 0.0

    tpr = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return tpr - fpr


def select_validation_threshold(
    y_val: np.ndarray,
    val_scores: np.ndarray,
    *,
    objective: Literal["f1", "youden_j"] = "f1",
) -> tuple[float, dict[str, float | int | None]]:
    """Select a binary threshold strictly in (0, 1) using O(N log N) sorted cumulative counts.

    Candidate thresholds are derived from distinct validation scores strictly within
    (0, 1) and midpoints separating boundary scores (such as 1.0 or 0.0) so every
    achievable ``score >= threshold`` partition is evaluated in a single linear pass
    over score-sorted groups without splitting tied scores.
    """
    y_arr = np.asarray(y_val)
    if y_arr.dtype == bool or (
        isinstance(y_arr.dtype, np.dtype) and np.issubdtype(y_arr.dtype, np.complexfloating)
    ):
        raise TypeError("Validation labels must be binary integers 0 or 1.")
    for raw_v in y_arr.tolist():
        if isinstance(raw_v, (bool, np.bool_, complex, np.complexfloating)):
            raise TypeError("Validation labels must be binary integers 0 or 1.")

    s_arr = np.asarray(val_scores, dtype=np.float64)
    if (
        y_arr.ndim != 1
        or s_arr.ndim != 1
        or len(y_arr) == 0
        or len(y_arr) != len(s_arr)
    ):
        raise ValueError("Validation labels and scores must be non-empty 1D arrays of equal length.")
    if not np.all(np.isin(y_arr, (0, 1))) or not np.all(y_arr == np.floor(y_arr)):
        raise ValueError("Validation labels must contain only integers 0 and 1.")
    if not np.all(np.isfinite(s_arr)) or np.any(s_arr < 0.0) or np.any(s_arr > 1.0):
        raise ValueError("Validation scores must be finite and within [0.0, 1.0].")

    y_int = y_arr.astype(np.int64)
    total_pos = int(np.sum(y_int == 1))
    total_neg = int(np.sum(y_int == 0))
    if total_pos == 0 or total_neg == 0:
        raise ValueError(
            "Validation partition must contain both class 0 and class 1 samples for threshold selection."
        )

    # Sort descending by score so cumulative sums represent prefix predictions (score >= t).
    order = np.argsort(-s_arr, kind="mergesort")
    sorted_scores = s_arr[order]
    sorted_labels = y_int[order]

    # Identify group boundaries where distinct score values change.
    diff_mask = np.empty(len(sorted_scores), dtype=bool)
    diff_mask[0] = True
    if len(sorted_scores) > 1:
        diff_mask[1:] = sorted_scores[1:] != sorted_scores[:-1]
    group_starts = np.flatnonzero(diff_mask)
    group_ends = np.append(group_starts[1:], len(sorted_scores))
    distinct_scores = sorted_scores[group_starts]

    cum_pos = np.cumsum(sorted_labels == 1)
    cum_neg = np.cumsum(sorted_labels == 0)

    best_threshold = 0.5
    best_value = -float("inf")
    best_counts = (0, 0, total_pos, total_neg)

    def _consider(candidate: float, tp: int, fp: int, fn: int, tn: int) -> None:
        nonlocal best_threshold, best_value, best_counts
        if not (0.0 < candidate < 1.0) or not math.isfinite(candidate):
            return
        obj = _objective_from_counts(tp=tp, fp=fp, fn=fn, tn=tn, objective=objective)
        if (
            obj > best_value
            or (
                obj == best_value
                and abs(candidate - 0.5) < abs(best_threshold - 0.5)
            )
            or (
                obj == best_value
                and abs(candidate - 0.5) == abs(best_threshold - 0.5)
                and candidate < best_threshold
            )
        ):
            best_value = obj
            best_threshold = candidate
            best_counts = (tp, fp, fn, tn)

    # Evaluate predicting all negative (requires threshold > highest score if < 1.0).
    if distinct_scores[0] < 1.0:
        _consider(
            (float(distinct_scores[0]) + 1.0) / 2.0,
            tp=0,
            fp=0,
            fn=total_pos,
            tn=total_neg,
        )

    # Evaluate each score group prefix boundary in O(1) per distinct score.
    for idx, (end_idx, group_score) in enumerate(
        zip(group_ends, distinct_scores, strict=True)
    ):
        tp = int(cum_pos[end_idx - 1])
        fp = int(cum_neg[end_idx - 1])
        fn = total_pos - tp
        tn = total_neg - fp

        s_val = float(group_score)
        if 0.0 < s_val < 1.0:
            _consider(s_val, tp=tp, fp=fp, fn=fn, tn=tn)
        elif s_val == 1.0:
            next_score = float(distinct_scores[idx + 1]) if idx + 1 < len(distinct_scores) else 0.0
            _consider((1.0 + next_score) / 2.0, tp=tp, fp=fp, fn=fn, tn=tn)

    # Ensure 0.5 is always evaluated if no threshold fell strictly inside (0, 1).
    if best_value == -float("inf"):
        preds = (s_arr >= 0.5).astype(np.int64)
        tp = int(np.sum((y_int == 1) & (preds == 1)))
        fp = int(np.sum((y_int == 0) & (preds == 1)))
        _consider(0.5, tp=tp, fp=fp, fn=total_pos - tp, tn=total_neg - fp)

    tp, fp, fn, tn = best_counts
    metrics = _confusion_metrics(tp=tp, fp=fp, fn=fn, tn=tn)
    metrics["objective_score"] = float(best_value)
    return float(best_threshold), metrics


def train_lightgbm_model(
    dataset: ValidatedDataset,
    *,
    output_dir: Path,
    config: TrainingConfig | None = None,
) -> TrainingResult:
    """Train a LightGBM binary classifier on train split and select threshold on val split."""
    cfg = config or TrainingConfig()
    if dataset.feature_names != FEATURE_NAMES:
        raise ValueError("Dataset feature names do not match pe-v1 ordering.")

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = (output_dir / "lightgbm.txt").resolve()
    metadata_path = (output_dir / "lightgbm.metadata.json").resolve()

    if cfg.is_synthetic and model_path == get_settings().model_path.resolve():
        raise ValueError(
            "Synthetic verification models must never be written to production MODEL_PATH."
        )

    pos_count = int(np.sum(dataset.y_train == 1))
    neg_count = int(np.sum(dataset.y_train == 0))
    if pos_count == 0 or neg_count == 0:
        raise ValueError("Training partition must contain both class 0 and class 1 samples.")

    lgb_kwargs: dict[str, Any] = {
        "objective": "binary",
        "n_estimators": cfg.n_estimators,
        "learning_rate": cfg.learning_rate,
        "num_leaves": cfg.num_leaves,
        "min_child_samples": cfg.min_child_samples,
        "random_state": cfg.random_seed,
        "n_jobs": cfg.n_jobs,
        "deterministic": True,
        "force_row_wise": True,
        "verbosity": -1,
    }
    # Never combine is_unbalance=True and scale_pos_weight simultaneously.
    if cfg.imbalance_strategy == "scale_pos_weight":
        lgb_kwargs["is_unbalance"] = False
        lgb_kwargs["scale_pos_weight"] = float(neg_count / pos_count)
    elif cfg.imbalance_strategy == "is_unbalance":
        lgb_kwargs["is_unbalance"] = True
    else:
        lgb_kwargs["is_unbalance"] = False

    x_train_df = pd.DataFrame(dataset.X_train, columns=list(FEATURE_NAMES))
    x_val_df = pd.DataFrame(dataset.X_val, columns=list(FEATURE_NAMES))

    estimator = lgb.LGBMClassifier(**lgb_kwargs)
    estimator.fit(x_train_df, dataset.y_train)

    val_scores = np.asarray(estimator.predict_proba(x_val_df)[:, 1], dtype=np.float64)
    threshold, val_metrics = select_validation_threshold(
        dataset.y_val,
        val_scores,
        objective=cfg.threshold_objective,
    )

    estimator.booster_.save_model(str(model_path))
    artifact_sha256 = compute_file_sha256(model_path)

    training_mode: Literal["synthetic_verification", "genuine_ransomware_research"] = (
        "synthetic_verification" if cfg.is_synthetic else "genuine_ransomware_research"
    )
    metadata = ModelArtifactMetadata(
        model_name=cfg.model_name,
        model_version=cfg.model_version,
        artifact_format=EXPECTED_ARTIFACT_FORMAT,
        artifact_sha256=artifact_sha256,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_names=FEATURE_NAMES,
        category_map_version=CATEGORY_MAP_VERSION,
        extractor_version=EXPECTED_EXTRACTOR_VERSION,
        dataset_provenance=cfg.dataset_provenance,
        split_manifest_id=cfg.split_manifest_id,
        dataset_fingerprint=dataset.dataset_fingerprint,
        training_config=cfg.model_dump(),
        random_seed=cfg.random_seed,
        decision_threshold=threshold,
        validation_objective=cfg.threshold_objective,
        validation_metrics=val_metrics,
        package_versions={
            "lightgbm": lgb.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit-learn": sklearn.__version__,
        },
        trained_at=datetime.now(UTC),
        is_synthetic=cfg.is_synthetic,
        training_mode=training_mode,
    )
    metadata_path.write_text(metadata.model_dump_json(indent=2), encoding="utf-8")

    return TrainingResult(
        model_path=model_path,
        metadata_path=metadata_path,
        metadata=metadata,
    )
