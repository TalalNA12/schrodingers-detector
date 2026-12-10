# Classical ML Pipeline Documentation (Checkpoint 6B)

> [!IMPORTANT]
> Production ransomware classification remains **disabled** (`prediction.status = "not_evaluated"`, `model_available = false`). All training and evaluation runs in Checkpoint 6B use harmless synthetic numerical data strictly for software verification.

## 1. Dataset Input Format ([research/dataset.py](../research/dataset.py))
Numerical datasets (DataFrame, record sequences, or CSV via `load_dataset_csv`) must contain:
- **Required metadata columns**: `partition` (`"train" | "val" | "test"`) and `label` (`0` = benign, `1` = ransomware integer only; booleans and complex numbers are rejected). When `dataset_kind="genuine"`, canonical 64 lowercase hexadecimal `sha256` is also required.
- **Optional metadata columns** (strictly excluded from model feature matrices): `sample_id`, `sha256`, `group_id`, `filename`, `source_id`, `family_name`.
- **Feature columns**: The exact 24 numerical columns defined by `FEATURE_NAMES` in [backend/modules/pe_extractor.py](../backend/modules/pe_extractor.py), in exact `pe-v1` order, finite (`no NaN/Inf`), and real numeric types (booleans and complex values are rejected).

## 2. Sample Identity, Leakage Prevention & Dataset Fingerprints
- **Feature schema**: `pe-v1`; **API category map**: `pe-api-v1` (see [feature_schema.md](feature_schema.md)).
- **Offline extraction** ([research/extract_features.py](../research/extract_features.py)) invokes `ingest_bytes()` and `extract_pe_features()` directly so training and live inference share identical SHA-256 identity and `pe-v1` semantics.
- **Leakage prevention**: `validate_numerical_dataset()` validates canonical `sha256` digests, non-blank `sample_id`/`group_id`, zero `sha256`/`sample_id`/`group_id` overlap across `train`/`val`/`test`, and zero conflicting labels for identical samples (regardless of manually assigned `sample_id`).
- **Dataset fingerprint**: `compute_dataset_fingerprint()` produces a deterministic SHA-256 digest covering `feature_schema_version`, `category_map_version`, `FEATURE_NAMES`, partition counts, and sorted per-row digests of `(partition, label, sha256, sample_id, group_id, float64_features)`. `evaluate_model_artifact()` verifies this fingerprint matches the trained model metadata before running held-out evaluation. Computing the fingerprint is strictly for audit/provenance binding and never influences model fitting, hyperparameters, or threshold selection.

## 3. Integration Boundary with Dataset Preparation
Tayyeba's `research/prepare_dataset.py` (when implemented) will provide an audited split manifest containing `sha256`, `group_id`, `partition`, `label`, and dataset provenance. Real-sample extraction and RanDS dataset handling remain blocked until `SEC-01`..`SEC-04`, `SEC-19`, and `SEC-20` in [security_hardening.md](security_hardening.md) are satisfied.

## 4. Training, Threshold Selection & Evaluation Workflows
- **Training** ([research/train_model.py](../research/train_model.py)):
  - Fits LightGBM (`objective="binary"`, deterministic seed, bounded `n_jobs <= 2` in tests) strictly on `(X_train, y_train)` with single-option class imbalance handling (`scale_pos_weight` or `is_unbalance`).
  - **Threshold selection**: `select_validation_threshold()` runs an `O(N log N)` sorted-score cumulative confusion-count algorithm strictly on `(X_val, y_val)` (requiring both class `0` and class `1`). Candidate thresholds strictly in `(0.0, 1.0)` are evaluated across distinct validation score boundaries and midpoints for `score >= threshold` without splitting tied scores, maximizing `f1` or `youden_j` (breaking ties closest to `0.5`, then smaller threshold). Held-out `test` data is never accessed during fitting or threshold selection.
  - Saves native LightGBM text format (`lightgbm.txt`) and companion metadata (`lightgbm.metadata.json`).
- **Evaluation** ([research/evaluate_model.py](../research/evaluate_model.py)):
  - Evaluates on `(X_test, y_test)` at the fixed validation-selected threshold (`positive_class = 1`) after verifying `dataset_fingerprint`, `feature_schema_version`, and `category_map_version`.
  - Computes F1 directly from confusion counts (`2 * TP / (2 * TP + FP + FN)`), returning `None` only when `2 * TP + FP + FN == 0`. Undefined metrics are reported as `None` and listed in `undefined_metrics`.
  - Raw LightGBM outputs are documented as uncalibrated scores, not calibrated probabilities.

## 5. Artifact Format, Metadata Trust & Synthetic Restrictions
- Artifacts use LightGBM native text format (`lightgbm_text`); pickle/joblib deserialization is prohibited (`SEC-14`).
- `load_classifier()` ([backend/modules/classifier.py](../backend/modules/classifier.py)) performs single-read bounded file loading (`<= 50 MiB` model, `<= 1 MiB` metadata), hashes the loaded bytes in memory (avoiding post-hash file reopen TOCTOU), validates `ModelArtifactMetadata` (including explicit UTC `trained_at`, `extractor_version`, `dataset_fingerprint`, `pe-v1`, `pe-api-v1`, `FEATURE_NAMES`), and loads `lgb.Booster(model_str=...)`.
- **Trust model**: Companion metadata and self-declared flags/hashes alone are never trusted for production activation. Production loading (`production_approved=True`) requires an independent `TrustedModelApproval` record binding both `expected_artifact_sha256` and `expected_metadata_sha256`, and unconditionally rejects `is_synthetic=True`.
- Synthetic verification models (`is_synthetic=True`, `training_mode="synthetic_verification"`) cannot be written to `MODEL_PATH` and require `allow_synthetic=True` (with `production_approved=False`) for test loading.

## 6. Future Classifier Activation Procedure
1. Complete genuine training prerequisites: audited RanDS manifest (`SEC-19`), isolated lab extraction if raw PEs are used (`SEC-04`), held-out evaluation review, and human developer approval.
2. Load via `load_classifier(..., trusted_approval=TrustedModelApproval(...), production_approved=True)`, supplying independently recorded model and metadata SHA-256 digests.
3. Wire `pipeline.py` to populate `ModelVersion` and `Analysis.prediction_status` (`complete` on valid prediction, `error` on inference failure while preserving structural PE evidence), and update `GET /api/v1/health` `model_available`.

## 7. Hardware Constraints & Test Configuration
Current development laptop: Intel Core i5-1235U (10 physical / 12 logical cores), 8 GB installed RAM (~892 MiB free during baseline inspection), integrated Intel UHD Graphics. Automated tests use small synthetic datasets (`12–16` rows per partition), `n_estimators=8–10`, and `n_jobs <= 2`.

## 8. Deferred Pre-Genuine-Training Technical Debt

The following integrity requirements remain deferred until genuine research training (Checkpoint 6C) and must not be marked resolved before implementation and independent verification:

- **ML-01**: `ValidatedDataset` contains mutable NumPy arrays and metadata. A previously calculated fingerprint does not automatically establish that the current evaluation arrays remain unchanged. Before genuine experiments, enforce immutable validated data or recompute and verify fingerprints from the actual consumed data.
- **ML-02**: Dataset classification and `TrainingConfig.is_synthetic` are not fully bound. Before genuine training, enforce consistent dataset classification, independently approved dataset provenance and artifact designation. Synthetic numerical data must never be represented as genuine ransomware research.
- **ML-03**: Perform a final threshold-selection numerical edge-case review before formal research experiments, including floating-point boundary behavior and consistency between selected thresholds and reported confusion counts.
