# AGENTS.md — Schrödinger's Detector

## 1. Purpose and current milestone

This repository contains the COMSATS University Islamabad BS Cyber Security FYP, Schrödinger's Detector: An Explainable Hybrid Quantum-Classical Prototype for Static Ransomware Detection Using RanDS.

Current milestone: FYP-I, proposed 30% implementation (`v0.1.0-fyp1`). The mandatory prototype is a local static PE analysis application with a real Streamlit frontend, FastAPI backend, SQLite persistence and CRUD, safe ingestion, structural PE feature extraction, deterministic grayscale visualization, analysis history, analyst notes and JSON reporting. LightGBM training and inference are conditional on suitable data, an approved lab, and available time. Supervisor acceptance of the model-free milestone is not yet confirmed.

Do not implement CNN training, feature fusion, quantum ML, open-set family attribution, advanced XAI or PDF reports during this milestone unless both developers agree to a revised scope. Never present planned features as implemented.

## 2. Read before working

Read this file and the relevant current repository documents before making changes:

- `README.md`: current implementation status, setup, launch and collaboration workflow.
- `docs/scope.md`: deliverables and acceptance criteria.
- `docs/security.md`: mandatory safety requirements.
- `docs/security_hardening.md`: security requirements register (`SEC-01`–`SEC-20`) and pre-malware blockers.
- `docs/architecture.md`: component boundaries.
- `docs/database.md`: database schema.
- `docs/api_contract.md`: frontend/backend interface.
- `docs/feature_schema.md`: feature definitions and ordering.
- `docs/ml_pipeline.md`: preliminary classical ML pipeline and deferred requirements (`ML-01`–`ML-03`).
- `docs/progress.md`: verified progress, baseline and blockers.

Use the agreed supervisor requirements and scope first, then approved repository contracts, assigned checkpoints and GitHub issues (when present). If they conflict, report the conflict and obtain agreement rather than silently changing a contract. Read the actual current files; do not infer their contents from an old chat. If repository access is unavailable, request the relevant files or terminal output.

Development follows verified checkpoints rather than a fixed seven-day sprint schedule. Verify actual repository progress and test evidence rather than assuming any task or teammate deliverable is complete.

## 3. Ownership

Talal Nadeem Awan (backend, security and classical ML):

- `backend/main.py`, `backend/config.py`, `backend/schemas.py`.
- `backend/api/`, `backend/database/`.
- Existing backend modules and security helpers: `backend/modules/_pe_validation.py`, `ingestion.py`, `pe_extractor.py`, `pipeline.py`, `classifier.py`, `reporting.py`.
- `research/dataset.py`, `research/extract_features.py`, `research/train_model.py`, `research/evaluate_model.py`.
- Associated backend, security and ML tests, plus dependency maintenance.

Tayyeba Usman (frontend, vision and dataset preparation):

- `frontend/` including the API client, upload interface, evidence visualization, history and notes.
- `backend/modules/binary_image.py` and its tests.
- `research/prepare_dataset.py`, RanDS metadata audit and partition preparation.
- Frontend tests and related frontend documentation.

Shared: technical contracts and integration decisions, including architecture, API and feature contracts, database design, integration tests, shared documentation and release verification. Proposed file names may evolve by mutual agreement. Do not edit another developer's owned files, shared contracts or dependency definitions without coordination. The frontend must use the backend API, not directly access the database or independently parse executable contents.

## 4. Engineering rules

- Use Python 3.12 and the existing dependency files. Use the Windows lock file where applicable; verify platform-specific installations.
- Follow the existing API, database and feature contracts. Do not invent incompatible endpoints, fields or feature orders.
- Keep changes small, readable, modular and testable. Prefer straightforward implementations over unnecessary abstractions or infrastructure.
- Validate external inputs; use structured errors and parameterized database operations. Do not expose tracebacks or sensitive data to users.
- Keep static analysis separate from classification. If no validated model is available, report classification as not performed according to the API contract; do not invent a verdict or confidence score.
- Keep training and inference feature schemas consistent. Use genuine held-out evaluation, avoid leakage, and document model and dataset provenance. Do not fabricate metrics.
- Clearly label development mocks and fixtures. They must not be presented as actual analysis results in the integrated demonstration.
- Use existing pytest and Ruff tooling. Add tests for the changed behavior and relevant failure cases. Report exactly which checks ran and their results.

## 5. Security — mandatory

This is a public repository for defensive research. Follow `docs/security.md` and track pre-malware obligations in `docs/security_hardening.md`.

- Never intentionally execute or dynamically load an uploaded PE sample.
- Use harmless PE fixtures or synthetic data during ordinary development. A virtual environment is not a malware sandbox.
- Actual malicious binaries require an approved isolated lab. Do not download or process live ransomware on ordinary development hosts or send samples to external APIs, scanners or AI assistants.
- Enforce the documented upload limits, validate PE structure, treat filenames as untrusted, and bound parsing resources. Review temporary buffering and cleanup before real malware use.
- Bind development services to loopback. Do not expose the prototype publicly as an upload service.
- Do not retain raw executable uploads; follow the agreed storage contract for derived evidence.
- Never commit actual malware, raw datasets, sample archives, credentials, local databases, private evidence or unreviewed generated model artifacts. Keep them out of the public repository. `.gitignore` is not a security boundary.
- Load only trusted model artifacts. Do not deserialize untrusted files.
- Static analysis is not risk-free; a benign prediction does not establish file safety.
- Stop and report a security concern rather than weakening a safety control to make a test pass.

## 6. Git and collaboration

Development follows verified checkpoints rather than a fixed seven-day schedule.

- Before each task, verify the actual repository state (`git status`, current branch, `HEAD` commit, existing branches and relevant files). Preserve existing work and report unexpected changes.
- Each developer normally maintains one active implementation branch. Do not create unnecessary branches for minor tasks.
- Use focused commits for completed checkpoints and reviewed pull requests for integration.
- While `main` remains behind the active implementation branch (`feature/backend-foundation`), do not blindly branch from `main`; verify the agreed base branch and coordinate synchronization before creating or merging branches.
- Obtain explicit human authorization before creating or switching branches, committing, pushing, rebasing or merging. Never discard changes autonomously.
- Never bypass `main` branch protection and never force-push shared branches.
- Inspect staged file names and content before publishing to ensure no prohibited artifacts are included.
- GitHub issues may be created as needed; a project board is optional. The repository is the authoritative technical record, not either developer's AI chat. Significant interface changes must be agreed and documented before dependent work proceeds.

## 7. Agent coordination and developer assistance

Before beginning work in any session:

- Identify the developer, active branch and assigned checkpoint, along with dependencies and acceptance criteria.
- Read actual source code and repository documentation rather than relying on summaries or assuming teammate work is complete.
- Respect file ownership; coordinate before touching shared contracts, dependencies or teammate-owned files.
- Never claim a command, file inspection, test or verification was performed unless it actually ran and was observed.
- Report failed tests, unexpected repository state and blockers immediately; do not advance past a failed verification without addressing it.
- Obtain explicit human approval for significant architectural, interface or security decisions, as well as all Git write operations.

Provide step-by-step guidance appropriate to the developer's experience and operating system. Talal uses Windows CMD unless he specifies otherwise; verify Tayyeba's environment before giving platform-specific commands. Explain what each command or code change does, how to verify it and when to stop. Use file-based delivery or plain source code to avoid escaped Markdown copying errors. If blocked, identify the cause and propose a safe independent task or a coordinated fix. Protect mandatory functionality before attempting optional ML or visual polish.

## 8. Definition of done and handoff

A checkpoint or task is complete only when its acceptance criteria are met, relevant tests have actually passed, documentation and interfaces remain consistent, and no prohibited artifacts are staged. Distinguish locally verified work, open PRs and reviewed/merged work.

At the end of each checkpoint session, provide a concise handoff summary covering: developer, branch, `HEAD` commit, completed and pending tasks, tests/checks run with exact results, changes affecting the teammate, open blockers and recommended next checkpoint. Update `docs/progress.md` only for verified work, coordinating if another developer is editing it.

The final milestone requires a real end-to-end demonstration with harmless PE input, persistent results across restarts, working CRUD, genuine evidence and JSON export, accurate architecture/ERD, and honest limitations. The optional classifier must not destabilize the mandatory prototype.
