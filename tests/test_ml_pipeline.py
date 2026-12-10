"""Tests for research dataset validation, extraction prep, training, and evaluation."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.modules.pe_extractor import FEATURE_NAMES
from research.dataset import (
    DatasetValidationError,
    ValidatedDataset,
    load_dataset_records,
    validate_numerical_dataset,
)
from research.evaluate_model import evaluate_model_artifact, evaluate_scores
from research.extract_features import InMemorySampleSpec, extract_fixtures_to_dataset
from research.train_model import (
    TrainingConfig,
    select_validation_threshold,
    train_lightgbm_model,
)
from tests.pe_fixtures import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    SyntheticSection,
    build_synthetic_pe,
)


def _make_synthetic_dataframe(rows_per_partition: int = 12) -> pd.DataFrame:
    """Create a small deterministic synthetic numerical dataset for software tests."""
    rng = np.random.default_rng(123)
    records: list[dict[str, Any]] = []
    idx = 0
    for partition in ("train", "val", "test"):
        for local_i in range(rows_per_partition):
            label = 1 if local_i % 2 == 1 else 0
            row: dict[str, Any] = {
                "sha256": f"{idx:064x}",
                "sample_id": f"synth_{idx}",
                "group_id": f"grp_{partition}_{local_i // 2}",
                "partition": partition,
                "label": label,
                "filename": f"synthetic_{idx}.exe",
                "family_name": "synthetic_test_only",
            }
            for f_idx, fname in enumerate(FEATURE_NAMES):
                base = float((f_idx + 1) * (2 if label == 1 else 1))
                row[fname] = base + float(rng.uniform(0.0, 0.5))
            row["is_pe64"] = 1 if label == 1 else 0
            records.append(row)
            idx += 1
    return pd.DataFrame.from_records(records)


def test_valid_synthetic_dataset_separates_metadata_and_computes_fingerprint() -> None:
    df = _make_synthetic_dataframe(10)
    dataset = validate_numerical_dataset(df)

    assert isinstance(dataset, ValidatedDataset)
    assert dataset.feature_names == FEATURE_NAMES
    assert dataset.X_train.shape == (10, 24)
    assert dataset.X_val.shape == (10, 24)
    assert dataset.X_test.shape == (10, 24)
    assert dataset.X_train.dtype == np.float64
    assert dataset.y_train.dtype == np.int64
    assert len(dataset.dataset_fingerprint) == 64
    assert "sha256" in dataset.metadata_df.columns
    assert "family_name" in dataset.metadata_df.columns

    # Shuffling row order preserves exact fingerprint.
    shuffled = validate_numerical_dataset(df.sample(frac=1.0, random_state=7))
    assert shuffled.dataset_fingerprint == dataset.dataset_fingerprint


@pytest.mark.parametrize(
    "mutator",
    [
        "missing_feature",
        "extra_feature",
        "duplicate_feature",
        "wrong_order",
        "non_numeric",
        "complex_feature",
        "bool_mixed_in_feature",
        "nan_value",
        "inf_value",
        "invalid_label",
        "bool_mixed_in_label",
        "empty_df",
        "sample_overlap",
        "group_overlap",
        "conflicting_labels",
        "blank_group_id",
        "invalid_sha256",
    ],
)
def test_dataset_validation_rejects_invalid_inputs_and_leakage(mutator: str) -> None:
    df = _make_synthetic_dataframe(6)

    if mutator == "missing_feature":
        df = df.drop(columns=[FEATURE_NAMES[-1]])
    elif mutator == "extra_feature":
        df["unexpected_col"] = 1.0
    elif mutator == "duplicate_feature":
        df = pd.concat([df, df[[FEATURE_NAMES[0]]]], axis=1)
    elif mutator == "wrong_order":
        cols = list(df.columns)
        i1, i2 = cols.index(FEATURE_NAMES[0]), cols.index(FEATURE_NAMES[1])
        cols[i1], cols[i2] = cols[i2], cols[i1]
        df = df[cols]
    elif mutator == "non_numeric":
        df[FEATURE_NAMES[0]] = "invalid_text"
    elif mutator == "complex_feature":
        df[FEATURE_NAMES[0]] = df[FEATURE_NAMES[0]].astype(complex) + 1j
    elif mutator == "bool_mixed_in_feature":
        df[FEATURE_NAMES[0]] = df[FEATURE_NAMES[0]].astype(object)
        df.loc[0, FEATURE_NAMES[0]] = True
    elif mutator == "nan_value":
        df.loc[0, FEATURE_NAMES[2]] = math.nan
    elif mutator == "inf_value":
        df.loc[0, FEATURE_NAMES[2]] = math.inf
    elif mutator == "invalid_label":
        df.loc[0, "label"] = 2
    elif mutator == "bool_mixed_in_label":
        df["label"] = df["label"].astype(object)
        df.loc[0, "label"] = True
    elif mutator == "empty_df":
        df = df.iloc[0:0]
    elif mutator == "sample_overlap":
        val_idx = df.index[df["partition"] == "val"][0]
        df.loc[val_idx, "sample_id"] = df.loc[0, "sample_id"]
        df.loc[val_idx, "label"] = df.loc[0, "label"]
    elif mutator == "group_overlap":
        val_idx = df.index[df["partition"] == "val"][0]
        df.loc[val_idx, "group_id"] = df.loc[0, "group_id"]
    elif mutator == "conflicting_labels":
        df.loc[1, "sample_id"] = df.loc[0, "sample_id"]
        df.loc[1, "label"] = 1 - int(df.loc[0, "label"])
    elif mutator == "blank_group_id":
        df.loc[0, "group_id"] = "   "
    elif mutator == "invalid_sha256":
        df.loc[0, "sha256"] = "A" * 64

    with pytest.raises(DatasetValidationError):
        validate_numerical_dataset(df)


def test_genuine_dataset_requires_canonical_sha256() -> None:
    df = _make_synthetic_dataframe(4).drop(columns=["sha256"])
    with pytest.raises(DatasetValidationError):
        validate_numerical_dataset(df, dataset_kind="genuine")


def test_offline_extraction_from_distinct_fixtures_and_content_leakage_rejection() -> None:
    pe_train = build_synthetic_pe(is_pe64=False)
    pe_val = build_synthetic_pe(
        is_pe64=True,
        sections=[
            SyntheticSection(
                name=".rwx",
                data=bytes(range(256)) * 2,
                characteristics=(
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
                ),
            )
        ],
    )
    pe_test = build_synthetic_pe(
        is_pe64=False,
        sections=[
            SyntheticSection(
                name=".text",
                data=b"\x90" * 512,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            SyntheticSection(
                name=".data",
                data=b"\x01\x02" * 256,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        ],
    )

    specs = [
        InMemorySampleSpec(
            raw_bytes=pe_train,
            sample_id="manual_train_1",
            label=0,
            partition="train",
            group_id="g1",
            filename="train.exe",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_val,
            sample_id="manual_val_1",
            label=1,
            partition="val",
            group_id="g2",
            filename="val.exe",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_test,
            sample_id="manual_test_1",
            label=0,
            partition="test",
            group_id="g3",
            filename="test.exe",
        ),
    ]
    dataset = extract_fixtures_to_dataset(specs)
    assert dataset.X_train.shape == (1, 24)
    assert dataset.X_val.shape == (1, 24)
    assert dataset.X_test.shape == (1, 24)
    assert dataset.metadata_df["sha256"].nunique() == 3

    # Identical bytes in train and test with DIFFERENT manual sample_id must be rejected!
    leaked_specs = [
        InMemorySampleSpec(
            raw_bytes=pe_train,
            sample_id="manual_id_alpha",
            label=0,
            partition="train",
            group_id="g1",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_val,
            sample_id="manual_id_beta",
            label=1,
            partition="val",
            group_id="g2",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_train,  # same bytes as train!
            sample_id="manual_id_gamma",
            label=0,
            partition="test",
            group_id="g3",
        ),
    ]
    with pytest.raises(DatasetValidationError, match="sha256"):
        extract_fixtures_to_dataset(leaked_specs)

    # Identical bytes with conflicting labels in same partition must be rejected!
    conflict_specs = [
        InMemorySampleSpec(
            raw_bytes=pe_train,
            sample_id="id_one",
            label=0,
            partition="train",
            group_id="g1",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_train,
            sample_id="id_two",
            label=1,
            partition="train",
            group_id="g1",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_val,
            sample_id="id_three",
            label=1,
            partition="val",
            group_id="g2",
        ),
        InMemorySampleSpec(
            raw_bytes=pe_test,
            sample_id="id_four",
            label=0,
            partition="test",
            group_id="g3",
        ),
    ]
    with pytest.raises(DatasetValidationError, match="Conflicting labels"):
        extract_fixtures_to_dataset(conflict_specs)


def test_training_is_reproducible_and_does_not_touch_test_split(tmp_path: Path) -> None:
    df = _make_synthetic_dataframe(16)
    dataset = validate_numerical_dataset(df)

    # Modify test partition only; trained model bytes and threshold must remain identical.
    df_alt_test = df.copy()
    test_mask = df_alt_test["partition"] == "test"
    df_alt_test.loc[test_mask, FEATURE_NAMES[0]] = 999999.0
    dataset_alt_test = validate_numerical_dataset(df_alt_test)

    cfg = TrainingConfig(
        model_version="0.1.0-synth-test",
        random_seed=77,
        n_jobs=2,
        n_estimators=10,
        num_leaves=7,
    )
    res_1 = train_lightgbm_model(dataset, output_dir=tmp_path / "run1", config=cfg)
    res_2 = train_lightgbm_model(dataset_alt_test, output_dir=tmp_path / "run2", config=cfg)

    assert res_1.model_path.is_file()
    assert res_1.metadata_path.is_file()
    assert res_1.metadata.is_synthetic is True
    assert res_1.metadata.training_mode == "synthetic_verification"
    assert res_1.metadata.artifact_sha256 == res_2.metadata.artifact_sha256
    assert res_1.metadata.decision_threshold == res_2.metadata.decision_threshold
    assert res_1.metadata.dataset_fingerprint == dataset.dataset_fingerprint
    assert 0.0 < res_1.metadata.decision_threshold < 1.0


def test_evaluate_model_artifact_binds_and_rejects_mismatched_provenance(
    tmp_path: Path,
) -> None:
    dataset_a = load_dataset_records(_make_synthetic_dataframe(12).to_dict(orient="records"))
    trained = train_lightgbm_model(
        dataset_a,
        output_dir=tmp_path / "eval_model",
        config=TrainingConfig(n_jobs=1, n_estimators=8, num_leaves=7),
    )

    # Matching provenance succeeds and records fingerprint.
    report = evaluate_model_artifact(
        dataset_a,
        model_path=trained.model_path,
        metadata_path=trained.metadata_path,
        allow_synthetic=True,
    )
    assert report.sample_count == 12
    assert report.dataset_fingerprint == dataset_a.dataset_fingerprint

    # Altered test dataset produces different fingerprint and must be rejected.
    df_b = _make_synthetic_dataframe(12)
    test_idx = df_b.index[df_b["partition"] == "test"][0]
    df_b.loc[test_idx, FEATURE_NAMES[0]] = 123456.0
    dataset_b = validate_numerical_dataset(df_b)
    assert dataset_b.dataset_fingerprint != dataset_a.dataset_fingerprint

    with pytest.raises(ValueError, match="fingerprint mismatch"):
        evaluate_model_artifact(
            dataset_b,
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )


def test_f1_metric_semantics_and_sklearn_parity() -> None:
    # 1. All predictions incorrect (tp=0, fp=2, fn=2, tn=0) -> f1 == 0.0, NOT None
    y1 = np.array([1, 1, 0, 0])
    s1 = np.array([0.1, 0.2, 0.8, 0.9])
    r1 = evaluate_scores(y1, s1, threshold=0.5)
    assert r1.precision == 0.0
    assert r1.recall == 0.0
    assert r1.f1 == 0.0
    assert r1.f1 == f1_score(y1, (s1 >= 0.5).astype(int), zero_division=0.0)
    assert "f1" not in r1.undefined_metrics

    # 2. No predicted positives when actual positives exist (tp=0, fp=0, fn=2, tn=2)
    y2 = np.array([1, 1, 0, 0])
    s2 = np.array([0.1, 0.2, 0.1, 0.2])
    r2 = evaluate_scores(y2, s2, threshold=0.5)
    assert r2.precision is None
    assert r2.recall == 0.0
    assert r2.f1 == 0.0
    assert r2.f1 == f1_score(y2, (s2 >= 0.5).astype(int), zero_division=0.0)
    assert "precision" in r2.undefined_metrics
    assert "f1" not in r2.undefined_metrics

    # 3. No actual or predicted positives (tp=0, fp=0, fn=0, tn=4) -> f1 is None
    y3 = np.array([0, 0, 0, 0])
    s3 = np.array([0.1, 0.2, 0.3, 0.4])
    r3 = evaluate_scores(y3, s3, threshold=0.5)
    assert r3.precision is None
    assert r3.recall is None
    assert r3.f1 is None
    assert r3.roc_auc is None
    assert r3.pr_auc_average_precision is None
    assert {"precision", "recall", "f1", "roc_auc", "pr_auc_average_precision"} <= set(
        r3.undefined_metrics
    )

    # 4. Perfect predictions
    y4 = np.array([1, 1, 0, 0])
    s4 = np.array([0.9, 0.8, 0.2, 0.1])
    r4 = evaluate_scores(y4, s4, threshold=0.5)
    assert r4.f1 == 1.0
    assert r4.roc_auc == 1.0
    assert r4.pr_auc_average_precision == 1.0

    # 5. Ordinary mixed predictions compared against scikit-learn
    y5 = np.array([1, 0, 1, 1, 0, 0, 1, 0])
    s5 = np.array([0.9, 0.8, 0.7, 0.4, 0.3, 0.6, 0.85, 0.15])
    p5 = (s5 >= 0.5).astype(int)
    r5 = evaluate_scores(y5, s5, threshold=0.5)
    assert r5.precision == pytest.approx(precision_score(y5, p5))
    assert r5.recall == pytest.approx(recall_score(y5, p5))
    assert r5.f1 == pytest.approx(f1_score(y5, p5))
    assert r5.roc_auc == pytest.approx(roc_auc_score(y5, s5))
    assert r5.pr_auc_average_precision == pytest.approx(average_precision_score(y5, s5))

    # 6. Dimension and complex/bool validation
    with pytest.raises(ValueError):
        evaluate_scores(np.array([0, 1]), np.array([0.1]), threshold=0.5)
    with pytest.raises(TypeError):
        evaluate_scores(np.array([True, False]), np.array([0.8, 0.2]), threshold=0.5)


def test_threshold_selection_matches_bruteforce_and_handles_edge_cases() -> None:
    def _bruteforce_best(
        y_val: np.ndarray,
        scores: np.ndarray,
        objective: str,
    ) -> float:
        unique_s = np.unique(scores)
        candidates = {float(s) for s in unique_s if 0.0 < float(s) < 1.0}
        if 1.0 in unique_s:
            lower = [float(s) for s in unique_s if s < 1.0]
            candidates.add((1.0 + (max(lower) if lower else 0.0)) / 2.0)
        if np.max(scores) < 1.0:
            candidates.add((float(np.max(scores)) + 1.0) / 2.0)
        if not candidates:
            candidates = {0.5}

        best_t = 0.5
        best_obj = -float("inf")
        for t in sorted(candidates):
            preds = (scores >= t).astype(np.int64)
            tp = int(np.sum((y_val == 1) & (preds == 1)))
            fp = int(np.sum((y_val == 0) & (preds == 1)))
            fn = int(np.sum((y_val == 1) & (preds == 0)))
            tn = int(np.sum((y_val == 0) & (preds == 0)))
            if objective == "f1":
                obj = (2.0 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else 0.0
            else:
                obj = (tp / (tp + fn)) - (fp / (fp + tn))
            if (
                obj > best_obj
                or (obj == best_obj and abs(t - 0.5) < abs(best_t - 0.5))
                or (obj == best_obj and abs(t - 0.5) == abs(best_t - 0.5) and t < best_t)
            ):
                best_obj = obj
                best_t = t
        return best_t

    cases = [
        # Duplicate scores + boundary 0.0 and 1.0
        (
            np.array([0, 0, 1, 1, 0, 1, 1]),
            np.array([0.0, 0.3, 0.3, 0.7, 0.7, 1.0, 1.0]),
        ),
        # All boundary 0.0 and 1.0
        (
            np.array([0, 0, 1, 1]),
            np.array([0.0, 0.0, 1.0, 1.0]),
        ),
        # Deterministic mixed scores
        (
            np.array([0, 1, 0, 1, 0, 1, 1, 0, 1, 0]),
            np.array([0.12, 0.45, 0.45, 0.62, 0.58, 0.88, 0.91, 0.21, 0.73, 0.35]),
        ),
    ]
    for y_case, s_case in cases:
        for obj in ("f1", "youden_j"):
            t_fast, metrics = select_validation_threshold(y_case, s_case, objective=obj)  # type: ignore[arg-type]
            t_ref = _bruteforce_best(y_case, s_case, obj)
            assert t_fast == pytest.approx(t_ref, abs=1e-12)
            assert metrics["objective_score"] is not None

    # Invalid validation inputs rejected
    with pytest.raises(ValueError):
        select_validation_threshold(np.array([0, 0, 0]), np.array([0.1, 0.2, 0.3]))
    with pytest.raises(ValueError):
        select_validation_threshold(np.array([0, 1]), np.array([0.5, math.nan]))
    with pytest.raises(ValueError):
        select_validation_threshold(np.array([0, 1]), np.array([0.5, 1.5]))
    with pytest.raises(TypeError):
        select_validation_threshold(np.array([False, True]), np.array([0.2, 0.8]))
