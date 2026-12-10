# Security Hardening Register — Schrödinger's Detector

This register tracks all outstanding security requirements, known implementation weaknesses, deferred controls, and operational limitations that must be addressed before processing actual malicious executable samples.

> [!CAUTION]
> Actual malware processing remains **prohibited** until all mandatory pre-malware security controls in this register are implemented, independently verified, and approved by the human developers in an appropriate isolated laboratory environment. The current application is approved for development using harmless synthetic fixtures only.

## Status Definitions

- **Implemented**: Code or configuration exists in the repository for the control, but independent verification is still pending.
- **Partially Implemented**: Initial or baseline checks exist (for example, in-process bounds checks), while full enforcement or isolation remains deferred.
- **Planned**: Not yet implemented; scheduled for a future checkpoint or pre-malware lab phase.
- **Independently Verified**: Implemented, tested, and verified by independent review against acceptance criteria.

## Maintenance Policy

At the end of every subsequent implementation assignment, newly discovered security limitations must be added to this register and existing items updated strictly based on verified evidence. Do not mark an item resolved merely because implementation code exists.

---

## Security Requirements Register

### SEC-01: Isolated PE parsing worker process
- **ID**: `SEC-01`
- **Affected Component**: `backend/modules/ingestion.py`, `backend/modules/pe_extractor.py`, future `backend/modules/pipeline.py`
- **Description**: PE parsing currently executes in-process inside the FastAPI application process via `pefile`. A parser crash, memory exhaustion, or native extension fault in-process would take down or compromise the API process.
- **Risk and Priority**: High / Critical (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Execute untrusted PE parsing inside a dedicated, short-lived worker subprocess with no shared mutable state and no network/filesystem privileges.
- **Verification and Acceptance Criteria**: Confirm PE parsing runs in a separate OS process; verify worker crash does not terminate the FastAPI process and returns a sanitized `422`/`500` error.
- **Relevant Checkpoint**: Pre-Malware Hardening (design proposal documented in [docs/worker_isolation.md](worker_isolation.md))
- **Evidence of Completion**: Architecture design proposal only in `docs/worker_isolation.md`; process isolation not yet implemented.

### SEC-02: Hard CPU and wall-clock processing limits
- **ID**: `SEC-02`
- **Affected Component**: `backend/modules/pe_extractor.py`, future worker runner
- **Description**: In-process `pefile` parsing has no hard CPU time or wall-clock timeout; pathological PE structures could stall a request handler.
- **Risk and Priority**: High / High (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Enforce OS-level CPU time and wall-clock timeout limits on the isolated parser worker and terminate timed-out workers cleanly.
- **Verification and Acceptance Criteria**: Automated test submits a slow/pathological parsing workload and verifies termination within the configured timeout with a controlled error response.
- **Relevant Checkpoint**: Pre-Malware Hardening
- **Evidence of Completion**: Pending.

### SEC-03: Hard parser memory limits
- **ID**: `SEC-03`
- **Affected Component**: `backend/modules/ingestion.py`, `backend/modules/pe_extractor.py`, future worker runner
- **Description**: In-process Python execution has no hard virtual/resident memory cap; `pefile` allocations on crafted headers or tables are only bounded by post-header structural limits.
- **Risk and Priority**: High / High (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Apply OS-level memory limits (e.g., job object / `RLIMIT_AS`) to the isolated parser worker process.
- **Verification and Acceptance Criteria**: Verify memory-exhaustion test case is terminated at the configured cap without crashing the host API service.
- **Relevant Checkpoint**: Pre-Malware Hardening
- **Evidence of Completion**: Pending.

### SEC-04: Approved isolated malware analysis environment
- **ID**: `SEC-04`
- **Affected Component**: Deployment / Lab Environment (`docs/security.md`)
- **Description**: Development currently occurs on an ordinary host virtual environment, which is not a malware sandbox.
- **Risk and Priority**: Critical / Critical (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Establish an approved, isolated laboratory VM/environment with networking disabled, shared folders/clipboard disabled, and restricted filesystem permissions before introducing any live ransomware samples.
- **Verification and Acceptance Criteria**: Documented lab approval and environment checklist signed off by the human developers.
- **Relevant Checkpoint**: Pre-Malware Lab Readiness
- **Evidence of Completion**: Pending.

### SEC-05: Complete malformed import-directory validation
- **ID**: `SEC-05`
- **Affected Component**: `backend/modules/pe_extractor.py`
- **Description**: `pefile` can emit warnings or skip descriptors silently when parsing malformed import tables. Partial validation exists (`_parse_normal_imports` checks `pe.get_warnings()` for `import`, `repeated symbol`, and `thunk` keywords, `import_size` bounds, `import_rva + import_size <= image_size`, empty descriptors, invalid DLL names), but edge cases in malformed thunk chains or bound/delay descriptors require ongoing verification.
- **Risk and Priority**: Medium / High
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Audit all `pefile` import-parsing warning paths and ensure every malformed or truncated import structure raises `PEExtractionError` rather than producing partial/zeroed vectors.
- **Verification and Acceptance Criteria**: Regression and fuzz tests covering malformed descriptors, corrupted thunks, and truncated import name entries all fail closed with `PEExtractionError`.
- **Relevant Checkpoint**: Checkpoints 2–3 / Security Hardening Pass (initial) / Pre-Malware Hardening (complete)
- **Evidence of Completion**: Unit tests in `tests/test_pe_extractor.py` and `tests/test_security_hardening.py` (`test_declared_import_directory_exceeding_image_or_size_limit_rejected`).

### SEC-06: File-backed import-directory boundary validation
- **ID**: `SEC-06`
- **Affected Component**: `backend/modules/pe_extractor.py`
- **Description**: The import directory header offset (`import_offset + 20 <= file_size`) and `import_rva + import_size <= image_size` are checked, but individual thunk arrays and `IMAGE_IMPORT_BY_NAME` strings referenced across RVAs still rely on `pefile`'s internal RVA mapping bounds.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Verify file-backed bounds across import descriptors, thunk tables, and name strings, rejecting out-of-file or unmapped references deterministically.
- **Verification and Acceptance Criteria**: Tests with out-of-bounds thunk RVAs and truncated name strings consistently raise `PEExtractionError`.
- **Relevant Checkpoint**: Checkpoints 2–3 / Security Hardening Pass (initial) / Pre-Malware Hardening (complete)
- **Evidence of Completion**: Partial check in `_parse_normal_imports` (`backend/modules/pe_extractor.py`).

### SEC-07: Import parsing workload limits
- **ID**: `SEC-07`
- **Affected Component**: `backend/modules/_pe_validation.py`, `backend/modules/pe_extractor.py`
- **Description**: `MAX_IMPORT_DIRECTORY_BYTES = 1 MiB` bounds declared import directory size pre-parse, `max_repeated_symbol = 120` bounds repeated symbol checks, and `MAX_IMPORT_ENTRIES = 10_000` caps extracted entries. However, the declared directory limit is not a hard limit on all `pefile` internal allocations or CPU time because `pefile` parses descriptors/thunks before `MAX_IMPORT_ENTRIES` iteration finishes.
- **Risk and Priority**: Medium / High
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Combine early descriptor-table size bounds with isolated worker CPU/memory limits (`SEC-02`, `SEC-03`) to prevent pathological import tables from exhausting resources during `parse_data_directories`.
- **Verification and Acceptance Criteria**: Verify oversized/cyclic import tables are bounded in time and memory before worker exhaustion.
- **Relevant Checkpoint**: Checkpoints 2–3 / Security Hardening Pass (initial) / Pre-Malware Hardening (complete)
- **Evidence of Completion**: Partial bounds in `backend/modules/_pe_validation.py` and `backend/modules/pe_extractor.py`.

### SEC-08: Overlapping section resource-consumption controls
- **ID**: `SEC-08`
- **Affected Component**: `backend/modules/_pe_validation.py`, `backend/modules/pe_extractor.py`
- **Description**: Implemented `MAX_CUMULATIVE_SECTION_BYTES = 32 * 1024 * 1024` (32 MiB) in `validate_and_open_pe()` (shared by both `ingest_bytes()` and `extract_pe_features()`) and deduplicated entropy computation via `entropy_cache` keyed by `(raw_offset, raw_size)` in `extract_pe_features()`. Rejects pathological overlapping section tables exceeding 32 MiB cumulative raw bytes with `MALFORMED_PE`. Note: static budgets do not guarantee compatibility with every arbitrary valid PE layout outside standard FYP-I limits, and independent fuzz verification remains pending.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Independently verify budget behavior against adversarial overlapping-section fixtures and combine with isolated worker CPU/memory limits (`SEC-02`, `SEC-03`).
- **Verification and Acceptance Criteria**: Synthetic PE with 200 overlapping sections exceeding 32 MiB cumulative raw size is rejected cleanly; valid overlapping sections within budget reuse cached entropy.
- **Relevant Checkpoint**: Security Hardening Pass (initial) / Pre-Malware Hardening (independent verification)
- **Evidence of Completion**: `test_overlapping_sections_within_budget_succeed_and_excessive_budget_rejected` in `tests/test_security_hardening.py`.

### SEC-09: HTTP request-level upload size enforcement
- **ID**: `SEC-09`
- **Affected Component**: `backend/main.py` (`BoundedUploadMiddleware`), `backend/api/analysis.py`
- **Description**: `BoundedUploadMiddleware` enforces `MAX_UPLOAD_BYTES + 64 KiB` (`MULTIPART_OVERHEAD_BYTES`) on `POST /api/v1/analyses` both via `Content-Length` pre-check and a streaming `receive()` byte counter (without trusting `Content-Length`), and `create_analysis_endpoint` enforces `MAX_UPLOAD_BYTES` during `UploadFile.read()` and `request.form(max_files=1, max_fields=0, max_part_size=...)`. Independent security review under real server/proxy conditions remains pending.
- **Risk and Priority**: High / High
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Independently verify chunked/slowloris upload abort behavior under Uvicorn and any reverse proxy before processing untrusted samples.
- **Verification and Acceptance Criteria**: Independent test confirms oversized chunked/streamed uploads abort with `413` before buffering the full payload.
- **Relevant Checkpoint**: Checkpoint 4 (initial) / Pre-Malware Hardening (independent verification)
- **Evidence of Completion**: `test_oversized_upload_and_streaming_body_limit_without_content_length` in `tests/test_analysis_api.py`.

### SEC-10: Multipart temporary-file and buffering security review
- **ID**: `SEC-10`
- **Affected Component**: `backend/api/analysis.py`, Starlette `MultiPartParser` (`python-multipart`)
- **Description**: Inspected Starlette `1.10.0` `MultiPartParser.spool_max_size` (`1048576` bytes / 1 MiB) and `MultiPartParser.parse()`. Uploads larger than 1 MiB (up to 10 MiB) spool to an OS temporary file via `SpooledTemporaryFile`. `MultiPartParser.parse()` closes `_files_to_close_on_error` on `BaseException` (including `ClientDisconnect`, `FormParserError`, and middleware `_RequestBodyTooLargeError`), and `create_analysis_endpoint` closes `FormData` once via `await form.close()` in `finally`. However, OS temp-directory ACLs and process-crash cleanup remain unhardened for live malware.
- **Risk and Priority**: High / High (Pre-Malware Blocker)
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Configure dedicated restricted temp-directory ACLs or in-memory/isolated-worker spooling and verify deterministic cleanup on abrupt process crash before handling real malware.
- **Verification and Acceptance Criteria**: Documented buffering review and automated test confirming zero leftover temporary files after valid, failed, and crashed uploads.
- **Relevant Checkpoint**: Checkpoint 4 (initial) / Pre-Malware Hardening
- **Evidence of Completion**: Starlette `MultiPartParser` inspection (`spool_max_size=1048576`, `_files_to_close_on_error`), single `form.close()` path in `backend/api/analysis.py`, and multipart cleanup tests in `tests/test_analysis_api.py`.

### SEC-11: Raw executable retention and cleanup verification
- **ID**: `SEC-11`
- **Affected Component**: `backend/modules/ingestion.py`, `backend/modules/pipeline.py`, `backend/api/analysis.py`, `backend/database/models.py`
- **Description**: `ingest_bytes()` and `run_analysis_pipeline()` process bytes in memory without disk writes, `analyses` has no raw payload column, `build_json_report()` excludes raw/image bytes, and `UploadFile`/`FormData` are closed in `finally`. Temp-file cleanup under Starlette >1 MiB spooling during abrupt process termination remains unverified.
- **Risk and Priority**: High / High
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Verify in an isolated lab that no raw binary artifacts or uncleaned spooled temp files persist on disk after normal, error, or interrupted requests.
- **Verification and Acceptance Criteria**: End-to-end upload test confirms no raw binary artifacts exist on disk or in SQLite after analysis completion, failure, or worker crash.
- **Relevant Checkpoint**: Checkpoint 4–5 (initial) / Pre-Malware Hardening
- **Evidence of Completion**: `test_ingestion_does_not_persist_raw_executable_to_disk` (`tests/test_ingestion.py`) and `test_upload_valid_pe_returns_201_with_actual_evidence_and_persists` (`tests/test_analysis_api.py`).

### SEC-12: Concurrent analysis resource limits
- **ID**: `SEC-12`
- **Affected Component**: `backend/config.py`, `backend/main.py`, `backend/api/analysis.py`
- **Description**: Implemented non-blocking admission control using `threading.BoundedSemaphore(max_concurrent_analyses)` (default `2`, bounds `1`–`16`, configurable via `MAX_CONCURRENT_ANALYSES`) on `POST /api/v1/analyses`, returning `503 ANALYSIS_CAPACITY_EXHAUSTED` when saturated while keeping read-only endpoints responsive. Uses nested `try...finally` and `gate_lock` ownership handoff so multipart `form.close()` errors/cancellations cannot leak slots, cancellation before worker start releases capacity immediately while blocking delayed thread starts, and cancellation during active worker execution retains slot ownership until worker termination. Capacity is local per process and is an availability/resource control, **not** OS-level process isolation or malware containment. Admission capacity is released when the analysis worker completes, which may precede completion of asynchronous multipart cleanup. Consequently, the semaphore limits admitted parsing and analysis work but does not establish an absolute bound on all outstanding upload resources. Full resource containment remains deferred to the isolated-worker and upload-resource security architecture.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Independently verify under load and combine with isolated worker process caps (`SEC-01`..`SEC-03`).
- **Verification and Acceptance Criteria**: Deterministic tests verify same-lifespan saturation/recovery across success, invalid PE/multipart, `form.close()` errors, unexpected worker errors, and pre/mid-worker cancellation.
- **Relevant Checkpoint**: Security Hardening Pass (initial) / Pre-Malware Hardening
- **Evidence of Completion**: `test_same_lifespan_concurrency_saturation_failures_and_recovery`, `test_cancellation_before_and_during_worker_execution_preserves_semaphore_integrity`, and `test_openapi_spec_documents_503_capacity_response` in `tests/test_security_hardening.py`.

### SEC-13: Parser dependency vulnerability assessment
- **ID**: `SEC-13`
- **Affected Component**: `requirements.txt`, `requirements-lock.txt` (`pefile`, `Pillow`, `fastapi`, `starlette`, `python-multipart`, `lightgbm`, `SQLAlchemy`)
- **Description**: Inventoried exact pinned and installed versions in [docs/dependency_audit.md](dependency_audit.md); formal CVE/advisory lookup against OSV/GHSA/NVD has not yet been executed.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Planned`
- **Required Remediation**: Audit pinned dependency versions in `requirements-lock.txt` against known security advisories and document findings/upgrades before real malware testing.
- **Verification and Acceptance Criteria**: Documented dependency audit report with no unmitigated critical/high parser CVEs.
- **Relevant Checkpoint**: Pre-Malware Hardening
- **Evidence of Completion**: Dependency inventory and audit checklist in `docs/dependency_audit.md`.

### SEC-14: Trusted model artifact integrity verification
- **ID**: `SEC-14`
- **Affected Component**: `backend/modules/classifier.py`, `research/train_model.py`, `backend/database/models.py` (`model_versions.artifact_sha256`)
- **Description**: Implemented `backend/modules/classifier.py` using LightGBM's native text model format (`lightgbm_text`, loaded via `lgb.Booster(model_str=...)` from genuinely bounded `handle.read(max_bytes + 1)` single-read bytes to prevent post-hash TOCTOU reopen, unbounded allocation, and pickle/joblib deserialization). Validates `ModelArtifactMetadata` (`pe-v1`, `pe-api-v1`, `FEATURE_NAMES`, `extractor_version`, `dataset_fingerprint`, explicit UTC `trained_at`), requires `TrustedModelApproval` binding both `expected_artifact_sha256` and `expected_metadata_sha256` when `production_approved=True`, and rejects `is_synthetic=True` in production mode. Production inference remains disabled (`is_production_inference_enabled() == False`). Remaining limitations: no cryptographic signature/PKI infrastructure exists (relies on an independently managed trusted digest record), LightGBM native text-parser fuzz robustness is unverified against adversarial crafted model files, and genuine RanDS provenance/human activation governance remain pending.
- **Risk and Priority**: High / High
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Obtain an approved genuine model artifact with verified RanDS provenance (`SEC-19`), maintain an independently controlled `TrustedModelApproval` allowlist (never trusting self-declared metadata flags or companion hashes alone), and verify pipeline `error` fallback before enabling production inference.
- **Verification and Acceptance Criteria**: Independent review and tests confirm tampered model or metadata digests, incompatible extractor/schema versions, unapproved metadata mutations, and synthetic artifacts are rejected, and prediction status defaults to `not_evaluated` or `error` without failing structural analysis.
- **Relevant Checkpoint**: Checkpoint 6B (infrastructure) / Checkpoint 6C (production activation)
- **Evidence of Completion**: Unit and integration tests in `tests/test_classifier.py`, `tests/test_ml_pipeline.py`, and `tests/test_security_hardening.py` (`test_bounded_model_and_metadata_reads_enforce_read_limit_against_growing_file`).

### SEC-15: Malformed-input robustness and fuzz testing
- **ID**: `SEC-15`
- **Affected Component**: `backend/modules/ingestion.py`, `backend/modules/pe_extractor.py`, `backend/modules/_pe_validation.py`
- **Description**: Targeted malformed-input regression fixtures exist (`tests/test_security_hardening.py`, `tests/test_ingestion.py`, `tests/test_pe_extractor.py`), but systematic mutation/fuzzing campaigns of `pefile` and extractor boundaries have not yet been performed. Targeted regression tests do not provide comprehensive fuzz-testing assurance.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Run bounded mutation/fuzz testing over PE headers, section tables, and import directories to verify no unhandled exceptions or hangs occur.
- **Verification and Acceptance Criteria**: Fuzz suite completes without unhandled exceptions, crashes, or hangs; any discovered edge cases have regression tests.
- **Relevant Checkpoint**: Pre-Malware Hardening
- **Evidence of Completion**: Targeted regression tests in `tests/test_security_hardening.py` (`test_malformed_input_regression_matrix_returns_controlled_422_with_clean_db`).

### SEC-16: Network isolation verification
- **ID**: `SEC-16`
- **Affected Component**: Backend/Frontend services, analysis host (`docs/security.md`)
- **Description**: Backend defaults to `127.0.0.1` in `backend/config.py`, but runtime host network isolation and absence of outbound connections during analysis have not been verified in an isolated lab.
- **Risk and Priority**: High / High (Pre-Malware Blocker)
- **Current Status**: `Partially Implemented`
- **Required Remediation**: Verify loopback-only binding in runtime configuration and disable outbound networking in the dedicated malware analysis environment.
- **Verification and Acceptance Criteria**: Network verification confirms no external listeners and no outbound network access during sample analysis.
- **Relevant Checkpoint**: Pre-Malware Lab Readiness
- **Evidence of Completion**: Default `app_host="127.0.0.1"` verified in `tests/test_config.py`.

### SEC-17: Restricted filesystem and process privileges
- **ID**: `SEC-17`
- **Affected Component**: OS service / worker execution context
- **Description**: Development runs under the developer's normal user account without least-privilege filesystem ACLs or restricted process tokens.
- **Risk and Priority**: High / Medium (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Run backend and parser worker under a dedicated low-privilege account with read/write access restricted strictly to `storage/` and read-only access to application code.
- **Verification and Acceptance Criteria**: Privilege audit confirms parser worker cannot read/write outside designated directories.
- **Relevant Checkpoint**: Pre-Malware Lab Readiness
- **Evidence of Completion**: Pending.

### SEC-18: Worker failure, timeout and recovery testing
- **ID**: `SEC-18`
- **Affected Component**: Future isolated worker runner & `backend/modules/pipeline.py`
- **Description**: `run_analysis_pipeline()` rolls back the SQLAlchemy transaction on in-process extraction/image errors, but recovery behavior when an isolated parser worker crashes, times out, or is killed by OOM has not been implemented or tested.
- **Risk and Priority**: Medium / Medium
- **Current Status**: `Planned`
- **Required Remediation**: Implement deterministic cleanup and error translation on worker failure/timeout, ensuring no partial DB commits or orphaned processes remain.
- **Verification and Acceptance Criteria**: Automated tests simulate worker crash and timeout and verify clean DB rollback, process cleanup, and sanitized API error response.
- **Relevant Checkpoint**: Pre-Malware Hardening
- **Evidence of Completion**: Pending.

### SEC-19: Dataset provenance and safe sample handling procedure
- **ID**: `SEC-19`
- **Affected Component**: `research/`, `data/`, `docs/security.md`
- **Description**: RanDS dataset availability, checksums, split manifests, and offline handling procedures are not yet established.
- **Risk and Priority**: High / High (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Document dataset source, SHA-256 manifest, offline storage location outside the Git repository, and chain-of-custody handling rules before acquiring or processing real samples.
- **Verification and Acceptance Criteria**: Verified manifest and handling procedure approved by both developers; `git status` confirms zero dataset/sample files in repo.
- **Relevant Checkpoint**: Conditional ML / Pre-Malware Lab Readiness
- **Evidence of Completion**: Pending.

### SEC-20: Final pre-malware security acceptance review
- **ID**: `SEC-20`
- **Affected Component**: Entire Schrödinger's Detector system
- **Description**: Formal gate before any real ransomware or live malware sample may be submitted to the prototype.
- **Risk and Priority**: Critical / Critical (Pre-Malware Blocker)
- **Current Status**: `Planned`
- **Required Remediation**: Complete and verify `SEC-01` through `SEC-19`, conduct a final security walkthrough, and record explicit human developer sign-off.
- **Verification and Acceptance Criteria**: All `SEC-01`..`SEC-19` items verified as `Independently Verified` with written sign-off from both developers.
- **Relevant Checkpoint**: Pre-Malware Gate
- **Evidence of Completion**: Pending.
