"""Held-out evaluation of LightGBM binary models at fixed validation thresholds."""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
from pydantic import BaseModel, ConfigDict
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

from backend.modules.classifier import TrustedModelApproval, load_classifier
from research.dataset import ValidatedDataset


class EvaluationReport(BaseModel):
    """Structured held-out evaluation report (positive class = 1 / ransomware)."""

    model_config = ConfigDict(extra="forbid")

    positive_class: int = 1
    decision_threshold: float
    sample_count: int
    confusion_matrix: dict[str, int]
    accuracy: float
    precision: float | None
    recall: float | None
    f1: float | None
    roc_auc: float | None
    pr_auc_average_precision: float | None
    false_positive_count: int
    false_negative_count: int
    false_positive_rate: float | None
    false_negative_rate: float | None
    undefined_metrics: list[str]
    score_interpretation: str = (
        "Raw uncalibrated LightGBM binary score (not a calibrated probability)."
    )
    is_synthetic: bool
    split_manifest_id: str
    dataset_fingerprint: str
    model_version: str


def evaluate_scores(
    y_true: np.ndarray,
    scores: np.ndarray,
    *,
    threshold: float,
    model_version: str = "unknown",
    split_manifest_id: str = "unspecified",
    dataset_fingerprint: str = "unspecified",
    is_synthetic: bool = True,
) -> EvaluationReport:
    """Compute held-out binary classification metrics using a fixed threshold.

    F1 is computed directly from confusion counts: ``2 * TP / (2 * TP + FP + FN)``,
    returning ``None`` only when ``2 * TP + FP + FN == 0``. Other undefined
    metrics are returned as ``None`` and listed in ``undefined_metrics``.
    """
    y_arr = np.asarray(y_true)
    if y_arr.dtype == bool or (
        isinstance(y_arr.dtype, np.dtype) and np.issubdtype(y_arr.dtype, np.complexfloating)
    ):
        raise TypeError("y_true must contain integer binary values 0 and 1.")
    for raw_v in y_arr.tolist():
        if isinstance(raw_v, (bool, np.bool_, complex, np.complexfloating)):
            raise TypeError("y_true must contain integer binary values 0 and 1.")

    s_raw = np.asarray(scores)
    if isinstance(s_raw.dtype, np.dtype) and np.issubdtype(s_raw.dtype, np.complexfloating):
        raise TypeError("scores must not contain complex numbers.")
    for raw_s in s_raw.tolist():
        if isinstance(raw_s, (bool, np.bool_, complex, np.complexfloating)):
            raise TypeError("scores must contain real finite floats within [0.0, 1.0].")
    s_arr = s_raw.astype(np.float64)

    if y_arr.ndim != 1 or s_arr.ndim != 1 or len(y_arr) == 0 or len(y_arr) != len(s_arr):
        raise ValueError("y_true and scores must be non-empty 1D arrays of matching length.")
    if not np.all(np.isin(y_arr, (0, 1))) or not np.all(y_arr == np.floor(y_arr)):
        raise ValueError("y_true must contain only binary integers 0 and 1.")
    if not np.all(np.isfinite(s_arr)) or np.any(s_arr < 0.0) or np.any(s_arr > 1.0):
        raise ValueError("scores must contain finite values within [0.0, 1.0].")
    if not math.isfinite(threshold) or threshold <= 0.0 or threshold >= 1.0:
        raise ValueError("threshold must be finite and strictly within (0.0, 1.0).")

    y_int = y_arr.astype(np.int64)
    y_pred = (s_arr >= threshold).astype(np.int64)
    cm = confusion_matrix(y_int, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    total = len(y_int)
    accuracy = float((tp + tn) / total)
    undefined_metrics: list[str] = []

    if tp + fp > 0:
        precision: float | None = float(tp / (tp + fp))
    else:
        precision = None
        undefined_metrics.append("precision")

    if tp + fn > 0:
        recall: float | None = float(tp / (tp + fn))
    else:
        recall = None
        undefined_metrics.append("recall")

    f1_denom = 2 * tp + fp + fn
    if f1_denom > 0:
        f1: float | None = float(2.0 * tp / f1_denom)
    else:
        f1 = None
        undefined_metrics.append("f1")

    if fp + tn > 0:
        fpr: float | None = float(fp / (fp + tn))
    else:
        fpr = None
        undefined_metrics.append("false_positive_rate")

    if fn + tp > 0:
        fnr: float | None = float(fn / (fn + tp))
    else:
        fnr = None
        undefined_metrics.append("false_negative_rate")

    has_both_classes = len(np.unique(y_int)) == 2
    if has_both_classes:
        roc_auc: float | None = float(roc_auc_score(y_int, s_arr))
        pr_auc: float | None = float(average_precision_score(y_int, s_arr))
    else:
        roc_auc = None
        pr_auc = None
        undefined_metrics.extend(["roc_auc", "pr_auc_average_precision"])

    return EvaluationReport(
        decision_threshold=float(threshold),
        sample_count=total,
        confusion_matrix={"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1=f1,
        roc_auc=roc_auc,
        pr_auc_average_precision=pr_auc,
        false_positive_count=fp,
        false_negative_count=fn,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        undefined_metrics=undefined_metrics,
        is_synthetic=is_synthetic,
        split_manifest_id=split_manifest_id,
        dataset_fingerprint=dataset_fingerprint,
        model_version=model_version,
    )


def evaluate_model_artifact(
    dataset: ValidatedDataset,
    *,
    model_path: Path,
    metadata_path: Path,
    trusted_approval: TrustedModelApproval | None = None,
    allow_synthetic: bool = True,
) -> EvaluationReport:
    """Evaluate a validated LightGBM artifact on its provenance-matched held-out test partition."""
    classifier = load_classifier(
        model_path=model_path,
        metadata_path=metadata_path,
        trusted_approval=trusted_approval,
        allow_synthetic=allow_synthetic,
        production_approved=False,
    )

    if dataset.feature_schema_version != classifier.metadata.feature_schema_version:
        raise ValueError(
            "Dataset feature_schema_version does not match trained model metadata."
        )
    if dataset.category_map_version != classifier.metadata.category_map_version:
        raise ValueError(
            "Dataset category_map_version does not match trained model metadata."
        )
    if dataset.dataset_fingerprint != classifier.metadata.dataset_fingerprint:
        raise ValueError(
            "Dataset provenance fingerprint mismatch: evaluated dataset does not match "
            "the dataset/split manifest bound to the trained model artifact."
        )

    if len(dataset.X_test) == 0:
        raise ValueError("Held-out test partition must not be empty.")

    scores = classifier.predict_scores(dataset.X_test)
    return evaluate_scores(
        dataset.y_test,
        scores,
        threshold=classifier.metadata.decision_threshold,
        model_version=classifier.metadata.model_version,
        split_manifest_id=classifier.metadata.split_manifest_id,
        dataset_fingerprint=dataset.dataset_fingerprint,
        is_synthetic=classifier.metadata.is_synthetic,
    )
