"""Tests for LightGBM classifier loading, integrity checks, and production isolation."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.modules.classifier import (
    FeatureValidationError,
    ModelIntegrityError,
    ModelNotLoadedError,
    ModelSchemaError,
    TrustedModelApproval,
    is_production_inference_enabled,
    load_classifier,
)
from backend.modules.pe_extractor import FEATURE_NAMES, extract_pe_features
from research.dataset import validate_numerical_dataset
from research.train_model import TrainingConfig, TrainingResult, train_lightgbm_model
from tests.pe_fixtures import build_synthetic_pe


def _train_temp_synthetic_model(tmp_path: Path) -> TrainingResult:
    rng = np.random.default_rng(42)
    records: list[dict[str, Any]] = []
    idx = 0
    for partition in ("train", "val", "test"):
        for local_i in range(12):
            label = 1 if local_i % 2 == 1 else 0
            row: dict[str, Any] = {
                "sha256": f"{idx:064x}",
                "sample_id": f"synth_{idx}",
                "group_id": f"g_{partition}_{local_i}",
                "partition": partition,
                "label": label,
            }
            for f_idx, fname in enumerate(FEATURE_NAMES):
                row[fname] = float((f_idx + 1) * (2 if label == 1 else 1) + rng.uniform(0, 0.2))
            records.append(row)
            idx += 1
    dataset = validate_numerical_dataset(pd.DataFrame.from_records(records))
    return train_lightgbm_model(
        dataset,
        output_dir=tmp_path / "model",
        config=TrainingConfig(n_jobs=1, n_estimators=8, num_leaves=7),
    )


def _metadata_sha256(metadata_path: Path) -> str:
    return hashlib.sha256(metadata_path.read_bytes()).hexdigest()


def test_valid_synthetic_model_loads_with_bound_trust_in_verification_mode(
    tmp_path: Path,
) -> None:
    trained = _train_temp_synthetic_model(tmp_path)
    approval = TrustedModelApproval(
        expected_artifact_sha256=trained.metadata.artifact_sha256,
        expected_metadata_sha256=_metadata_sha256(trained.metadata_path),
        allow_synthetic=True,
    )
    clf = load_classifier(
        model_path=trained.model_path,
        metadata_path=trained.metadata_path,
        trusted_approval=approval,
        production_approved=False,
    )

    pe_features = extract_pe_features(build_synthetic_pe()).feature_vector
    result = clf.classify(pe_features)

    assert result.verdict in {"benign", "ransomware"}
    assert 0.0 <= result.ransomware_score <= 1.0
    assert result.is_synthetic is True
    mv = clf.to_model_version_dict()
    assert mv["artifact_sha256"] == trained.metadata.artifact_sha256
    assert mv["feature_schema_version"] == "pe-v1"


def test_synthetic_model_and_untrusted_production_loading_rejected(
    tmp_path: Path,
) -> None:
    trained = _train_temp_synthetic_model(tmp_path)
    meta_sha = _metadata_sha256(trained.metadata_path)

    with pytest.raises(ModelIntegrityError) as exc_info:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
        )
    assert exc_info.value.code == "SYNTHETIC_MODEL_PROHIBITED"

    approval = TrustedModelApproval(
        expected_artifact_sha256=trained.metadata.artifact_sha256,
        expected_metadata_sha256=meta_sha,
        allow_synthetic=True,
    )
    with pytest.raises(ModelIntegrityError) as prod_exc:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            trusted_approval=approval,
            production_approved=True,
        )
    assert prod_exc.value.code == "SYNTHETIC_MODEL_PROHIBITED"


def test_trusted_approval_rejects_modified_threshold_synthetic_flag_and_digests(
    tmp_path: Path,
) -> None:
    trained = _train_temp_synthetic_model(tmp_path)
    orig_meta_sha = _metadata_sha256(trained.metadata_path)
    approval = TrustedModelApproval(
        expected_artifact_sha256=trained.metadata.artifact_sha256,
        expected_metadata_sha256=orig_meta_sha,
        allow_synthetic=True,
    )

    meta = json.loads(trained.metadata_path.read_text(encoding="utf-8"))

    # 1. Modified decision_threshold in metadata fails metadata digest binding.
    mod_thresh = dict(meta, decision_threshold=0.91)
    trained.metadata_path.write_text(json.dumps(mod_thresh), encoding="utf-8")
    with pytest.raises(ModelIntegrityError) as exc1:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            trusted_approval=approval,
        )
    assert exc1.value.code == "UNTRUSTED_METADATA_HASH"

    # 2. Modified synthetic designation (self-declared genuine) fails metadata digest binding
    #    AND fails production approval when independent metadata hash is omitted.
    mod_synth = dict(meta, is_synthetic=False, training_mode="genuine_ransomware_research")
    trained.metadata_path.write_text(json.dumps(mod_synth), encoding="utf-8")
    with pytest.raises(ModelIntegrityError) as exc2:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            trusted_approval=approval,
        )
    assert exc2.value.code == "UNTRUSTED_METADATA_HASH"

    with pytest.raises(ModelIntegrityError) as exc2b:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            expected_artifact_sha256=trained.metadata.artifact_sha256,
            production_approved=True,
        )
    assert exc2b.value.code == "TRUSTED_APPROVAL_REQUIRED"

    # 3. Restore original metadata, test mismatched expected_artifact_sha256
    trained.metadata_path.write_text(json.dumps(meta), encoding="utf-8")
    bad_art_approval = TrustedModelApproval(
        expected_artifact_sha256="0" * 64,
        expected_metadata_sha256=_metadata_sha256(trained.metadata_path),
        allow_synthetic=True,
    )
    with pytest.raises(ModelIntegrityError) as exc3:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            trusted_approval=bad_art_approval,
        )
    assert exc3.value.code == "UNTRUSTED_ARTIFACT_HASH"


def test_tampered_artifact_and_missing_files_rejected(tmp_path: Path) -> None:
    trained = _train_temp_synthetic_model(tmp_path)

    with pytest.raises(ModelNotLoadedError):
        load_classifier(
            model_path=tmp_path / "nonexistent.txt",
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )

    with pytest.raises(ModelNotLoadedError):
        load_classifier(
            model_path=trained.model_path,
            metadata_path=tmp_path / "nonexistent.json",
            allow_synthetic=True,
        )

    trained.model_path.write_text(
        trained.model_path.read_text(encoding="utf-8") + "\n# tampered\n",
        encoding="utf-8",
    )
    with pytest.raises(ModelIntegrityError) as exc_info:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc_info.value.code == "ARTIFACT_HASH_MISMATCH"


def test_incompatible_metadata_schema_extractor_order_timestamp_and_threshold_rejected(
    tmp_path: Path,
) -> None:
    trained = _train_temp_synthetic_model(tmp_path)
    meta = json.loads(trained.metadata_path.read_text(encoding="utf-8"))

    # 1. Wrong feature schema version
    trained.metadata_path.write_text(
        json.dumps(dict(meta, feature_schema_version="pe-v999")), encoding="utf-8"
    )
    with pytest.raises(ModelSchemaError) as exc1:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc1.value.code == "FEATURE_SCHEMA_MISMATCH"

    # 2. Incompatible extractor identifier
    trained.metadata_path.write_text(
        json.dumps(dict(meta, extractor_version="other.extractor:v0")), encoding="utf-8"
    )
    with pytest.raises(ModelSchemaError) as exc_ext:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc_ext.value.code == "EXTRACTOR_VERSION_MISMATCH"

    # 3. Incorrect feature ordering
    swapped_names = list(FEATURE_NAMES)
    swapped_names[0], swapped_names[1] = swapped_names[1], swapped_names[0]
    trained.metadata_path.write_text(
        json.dumps(dict(meta, feature_names=swapped_names)), encoding="utf-8"
    )
    with pytest.raises(ModelSchemaError) as exc2:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc2.value.code == "FEATURE_ORDER_MISMATCH"

    # 4. Naive trained_at timestamp (missing timezone)
    trained.metadata_path.write_text(
        json.dumps(dict(meta, trained_at="2026-12-10T12:00:00")), encoding="utf-8"
    )
    with pytest.raises(ModelIntegrityError) as exc_ts:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc_ts.value.code == "MODEL_METADATA_INVALID"

    # 5. Invalid threshold (>= 1.0)
    trained.metadata_path.write_text(
        json.dumps(dict(meta, decision_threshold=1.5)), encoding="utf-8"
    )
    with pytest.raises(ModelIntegrityError) as exc3:
        load_classifier(
            model_path=trained.model_path,
            metadata_path=trained.metadata_path,
            allow_synthetic=True,
        )
    assert exc3.value.code == "MODEL_METADATA_INVALID"


def test_inference_rejects_nonfinite_bool_complex_and_invalid_feature_count(
    tmp_path: Path,
) -> None:
    trained = _train_temp_synthetic_model(tmp_path)
    clf = load_classifier(
        model_path=trained.model_path,
        metadata_path=trained.metadata_path,
        allow_synthetic=True,
    )
    valid_vec = extract_pe_features(build_synthetic_pe()).feature_vector

    short_vec = dict(valid_vec)
    short_vec.pop(FEATURE_NAMES[-1])
    with pytest.raises(FeatureValidationError):
        clf.classify(short_vec)

    nan_vec = dict(valid_vec)
    nan_vec[FEATURE_NAMES[0]] = math.nan
    with pytest.raises(FeatureValidationError):
        clf.classify(nan_vec)

    bool_vec: dict[str, Any] = dict(valid_vec)
    bool_vec[FEATURE_NAMES[1]] = np.bool_(True)
    with pytest.raises(FeatureValidationError):
        clf.classify(bool_vec)

    complex_vec: dict[str, Any] = dict(valid_vec)
    complex_vec[FEATURE_NAMES[0]] = 1 + 2j
    with pytest.raises(FeatureValidationError):
        clf.classify(complex_vec)


def test_backend_production_inference_remains_disabled(client: TestClient) -> None:
    assert is_production_inference_enabled() is False

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "model_available": False}

    resp = client.post(
        "/api/v1/analyses",
        files={"file": ("regression.exe", build_synthetic_pe(), "application/octet-stream")},
    )
    assert resp.status_code == 201
    assert resp.json()["prediction"] == {
        "status": "not_evaluated",
        "verdict": None,
        "ransomware_score": None,
        "model_version": None,
    }
