# FYP-I Development Progress

## Project summary

- **Project:** Schrödinger's Detector
- **Team:** Talal Nadeem Awan, Tayyeba Usman
- **Milestone:** FYP-I proposed 30% implementation (`v0.1.0-fyp1`) — supervisor acceptance unconfirmed
- **Current implementation branch:** `feature/backend-foundation` (`main` has not yet received the implementation)
- **Latest implementation baseline:** `b9c4dd4`

## Current verified baseline

- **Automated tests:** 107 reported passing tests (harmless PE fixtures and synthetic numerical data)
- **REST API:** 10 implemented endpoints under `/api/v1` (see [API contract](api_contract.md))
- **Feature schema:** 24 ordered numerical `pe-v1` features (see [Feature schema](feature_schema.md))
- **Production ML inference:** Disabled (`model_available = false`, `prediction.status = "not_evaluated"`)
- **Live malware handling:** Prohibited (see [Security guidelines](security.md) and [Security hardening register](security_hardening.md))

## Completed and published (on `feature/backend-foundation`)

- [x] Repository foundation work (repository setup, branch protection, folder layout, `.gitignore`, Python 3.12 `.venv`, pinned dependencies, foundational contracts), excluding the pending merge to `main`
- [x] Backend foundation (`backend/main.py`, `backend/config.py`, `backend/schemas.py`)
- [x] Database implementation (SQLite/SQLAlchemy connection, ORM models and CRUD in `backend/database/`)
- [x] Safe binary ingestion (`backend/modules/ingestion.py`, `backend/modules/_pe_validation.py` — bounded input, SHA-256 hashing, duplicate detection)
- [x] PE validation and structural feature extraction (`backend/modules/pe_extractor.py` — headers, sections, Shannon entropy, imports, 24 `pe-v1` features)
- [x] Analysis pipeline (`backend/modules/pipeline.py`, including dynamic hook for pending `binary_image.py`)
- [x] REST API and CRUD (10 endpoints across `backend/main.py`, `backend/api/analysis.py`, `backend/api/history.py`)
- [x] JSON reporting (`backend/modules/reporting.py` and `GET /api/v1/analyses/{id}/report`)
- [x] Preliminary classical ML infrastructure (`research/dataset.py`, `extract_features.py`, `train_model.py`, `evaluate_model.py`, `backend/modules/classifier.py`, verified on synthetic numerical data only; see [Classical ML pipeline](ml_pipeline.md))
- [x] Targeted prototype security hardening (streaming upload body limits, concurrent analysis admission control, overlapping-section/import bounds, trusted model-artifact checks; see [Security hardening register](security_hardening.md))

## Pending or blocked

### Git integration & collaboration

- [ ] Foundation PR merge (`setup/project-foundation`)
- [ ] `main` branch integration (review and merge of `feature/backend-foundation`)
- [ ] Tayyeba's implementation environment setup and work verification (do not assume any teammate deliverable is complete)

### Frontend & visualization (Tayyeba's assigned implementation)

- [ ] Binary-image conversion (`backend/modules/binary_image.py` and its tests)
- [ ] Streamlit frontend (`frontend/`)
- [ ] Frontend/backend integration and end-to-end verification

### Dataset & classical ML (conditional)

- [ ] RanDS dataset audit and partition preparation (`research/prepare_dataset.py`)
- [ ] Deferred ML integrity items `ML-01` through `ML-03` (details in [Classical ML pipeline](ml_pipeline.md))
- [ ] Genuine classifier training and held-out evaluation
- [ ] Production inference activation

### Security & pre-malware readiness

- [ ] Approved isolated malware analysis environment (`SEC-04`)
- [ ] Outstanding security requirements `SEC-01` through `SEC-20` (tracked in [Security hardening register](security_hardening.md), [Worker isolation proposal](worker_isolation.md) and [Dependency audit readiness](dependency_audit.md))

### Milestone acceptance & university deliverables

- [ ] Formal supervisor acceptance of the proposed FYP-I milestone (`v0.1.0-fyp1`)
- [ ] Final integrated end-to-end demonstration
- [ ] Formal FYP-I university report and presentation (including finalized architecture diagram, database ERD and prototype screenshots)

## Next steps

1. Final independent backend audit.
2. Tayyeba's Antigravity Orchestrator handover.
3. Her assigned implementation checkpoints (`binary_image.py`, `frontend/`, `prepare_dataset.py` and tests).
4. Joint integration and verification.
5. University report and presentation preparation.

## Progress reporting rule

Mark a task complete only after its implementation and relevant verification have actually been completed. See [AGENTS.md](../AGENTS.md) for checkpoint workflow, file ownership and handoff rules.
