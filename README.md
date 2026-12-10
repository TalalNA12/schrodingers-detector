# Schrödinger's Detector

An explainable hybrid quantum-classical prototype for static ransomware detection using RanDS.

## Overview

A COMSATS University Islamabad BS Cyber Security final year project for static analysis of Windows PE executables without executing them. The planned final system combines structural PE features, computer vision, classical ML, simulated quantum ML and explainability.

## Current status

> **Branch note:** The completed backend and preliminary ML implementation currently resides on `feature/backend-foundation` (baseline `b9c4dd4`). The `main` branch has not yet received this implementation.

### FYP-I milestone (`v0.1.0-fyp1`)

The proposed FYP-I vertical slice covers a local static PE analysis application with a FastAPI backend, SQLite persistence, safe ingestion, structural PE feature extraction, deterministic grayscale visualization, Streamlit frontend, history, analyst notes and JSON reporting. **This milestone is not yet complete**, and **formal supervisor acceptance of the proposed milestone remains unconfirmed**.

### Implemented on `feature/backend-foundation`

- **Backend foundation & configuration:** FastAPI application (`backend/main.py`), environment-backed settings (`backend/config.py`) and Pydantic schemas (`backend/schemas.py`).
- **Safe binary ingestion & PE feature extraction:** In-memory upload validation, SHA-256 hashing, duplicate detection (`backend/modules/ingestion.py`) and structural PE extraction yielding headers, sections, Shannon entropy, imports and 24 ordered numerical `pe-v1` features (`backend/modules/pe_extractor.py`).
- **Analysis pipeline & SQLite CRUD:** End-to-end static analysis orchestration (`backend/modules/pipeline.py`, with a dynamic hook for pending binary-image conversion), SQLAlchemy/SQLite persistence (`backend/database/`) and structured JSON reporting (`backend/modules/reporting.py`).
- **REST API:** 10 endpoints under `/api/v1` covering health, analysis submission, history listing/retrieval/deletion, derived image retrieval, JSON report download and analyst-note CRUD (`backend/api/`).
- **Preliminary classical ML infrastructure:** Dataset validation, offline feature extraction, LightGBM training/evaluation scripts (`research/dataset.py`, `extract_features.py`, `train_model.py`, `evaluate_model.py`) and bounded native-text artifact loading (`backend/modules/classifier.py`), exercised on harmless synthetic numerical data only.
- **Prototype security hardening:** Streaming upload size limits, concurrent analysis admission control (`MAX_CONCURRENT_ANALYSES`), bounded section/import validation and trusted-artifact checks (see [Security hardening register](docs/security_hardening.md)).
- **Automated test baseline:** 107 reported passing automated tests across `tests/` at commit `b9c4dd4`.

### Pending and current limitations

- **Frontend and binary-image integration are pending** (`frontend/` and `backend/modules/binary_image.py` are not yet implemented).
- **Preliminary classical ML infrastructure exists**, but **no genuine ransomware classifier has been trained** (RanDS dataset audit and preparation are pending).
- **Production inference remains disabled** (`GET /api/v1/health` returns `"model_available": false`; analyses report `prediction.status = "not_evaluated"`).
- **Actual malware processing is prohibited** until an approved isolated analysis environment and all pre-malware security requirements (`SEC-01`–`SEC-20`) are completed and verified.
- **Formal supervisor acceptance of the proposed milestone remains unconfirmed.**

## Repository layout

```text
backend/          FastAPI app, REST routes, SQLite CRUD and static analysis modules
frontend/         Streamlit dashboard (pending implementation)
research/         Dataset validation, feature extraction and preliminary ML scripts
model_artifacts/  Local generated model artifacts (ignored)
data/             Local research outputs (ignored; no live malware)
storage/          Local SQLite application database (ignored)
tests/            Automated backend, ML, security tests and harmless PE fixtures
docs/             Scope, technical contracts, security register, ML and progress docs
```

## Setup (Windows, Python 3.12)

Requires Git and Python 3.12. Clone the repository, check out the active implementation branch, and create a virtual environment:

```cmd
git clone https://github.com/TalalNA12/schrodingers-detector.git
cd schrodingers-detector
git checkout feature/backend-foundation
python -m venv .venv
```

Activate the virtual environment and install pinned dependencies (Windows CMD):

```cmd
.venv\Scripts\activate.bat
python -m pip install -r requirements-lock.txt
python -m pip check
```

Windows PowerShell activation uses `.venv\Scripts\Activate.ps1`. On Linux/macOS (where Windows lockfile resolution may differ):

```sh
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip check
```

Optional runtime overrides are documented in `.env.example` (environment variables are read from the process environment; `.env` is not auto-loaded).

## Running the backend and tests

Start the local FastAPI backend bound to loopback (`127.0.0.1:8000`):

```cmd
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **Health endpoint:** `http://127.0.0.1:8000/api/v1/health` (expected response: `{"status":"ok","model_available":false}`)

Run the automated test suite:

```cmd
python -m pytest
```

## Security restrictions

- Use **harmless PE fixtures and synthetic numerical data only** during ordinary development. A Python virtual environment is not a malware sandbox.
- **Actual malware processing is prohibited** until `SEC-01`–`SEC-20` in [docs/security_hardening.md](docs/security_hardening.md) are satisfied in an approved isolated laboratory environment.
- Keep services bound to loopback (`127.0.0.1`). Never expose the prototype publicly or transmit samples to external APIs or cloud scanners.
- Never commit malware, raw datasets, credentials, local databases or unapproved model artifacts. `.gitignore` is not a security boundary.
- Production ML inference remains disabled; static structural evidence alone does not establish file safety or ransomware identity.

## Collaboration

Development follows verified checkpoints on developer-owned implementation branches with focused commits and human-authorized Git operations. Because `main` does not yet contain `feature/backend-foundation`, verify the repository state and base branch before branching. Never bypass `main` branch protection or force-push shared branches. See [AGENTS.md](AGENTS.md) for ownership, workflow and verification rules.

## Documentation

- [Agent and collaboration rules](AGENTS.md)
- [Scope](docs/scope.md)
- [Progress tracker](docs/progress.md)
- [Security guidelines](docs/security.md)
- [Security hardening register](docs/security_hardening.md)
- [Worker isolation proposal](docs/worker_isolation.md)
- [Dependency audit readiness](docs/dependency_audit.md)
- [Architecture](docs/architecture.md)
- [Database design](docs/database.md)
- [API contract](docs/api_contract.md)
- [Feature schema](docs/feature_schema.md)
- [Classical ML pipeline](docs/ml_pipeline.md)

No open-source license has been selected. Public repository visibility does not grant a license to reuse the code.
