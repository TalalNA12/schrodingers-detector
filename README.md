# Schrödinger's Detector

An explainable hybrid quantum-classical prototype for static ransomware detection using RanDS.

## Overview

A COMSATS University Islamabad BS Cyber Security final year project for static analysis of Windows PE executables without executing them. The planned final system combines structural PE features, computer vision, classical ML, simulated quantum ML and explainability.

## FYP-I milestone

Version `v0.1.0-fyp1`: a working local frontend, REST API, SQLite database, safe ingestion, structural PE analysis, grayscale visualization, history, notes and JSON reporting. LightGBM training and live inference are conditional on suitable data, an approved lab and available time. No prediction is fabricated when a model is unavailable. This scope is proposed for supervisor acceptance, not a verified official grading allocation.

## Repository layout

```text
backend/          API, database and analysis modules
frontend/         Streamlit dashboard
research/         Dataset preparation and ML experiments
model_artifacts/  Local generated model artifacts (ignored)
data/             Local research outputs (ignored; no live malware)
storage/          Local application database (ignored)
tests/            Automated tests and harmless fixtures
docs/             Design and development documentation
```

## Setup

Requires Git and Python 3.12. Clone the repository and create a virtual environment:

```sh
git clone https://github.com/TalalNA12/schrodingers-detector.git
cd schrodingers-detector
python -m venv .venv
```

Windows CMD:

```cmd
.venv\Scripts\activate.bat
python -m pip install -r requirements-lock.txt
```

Linux/macOS (platform-specific resolution may differ):

```sh
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Verify with `python -m pip check`. Application launch instructions will be added after implementation. Do not assume the prototype is operational yet.

## Collaboration

Use short-lived feature branches from current `main`, test changes, inspect staged files, open pull requests and obtain teammate review before merging. Never force-push `main`.

## Security

Use harmless PE fixtures during development. A Python virtual environment is not a malware sandbox. Never commit malware, datasets, credentials, local databases or sensitive artifacts. Actual malware requires an approved isolated lab; see the security guidelines.

## Documentation

- [Scope](docs/scope.md)
- [Security](docs/security.md)
- [Progress](docs/progress.md)
- [Architecture](docs/architecture.md)
- [Database](docs/database.md)
- [API contract](docs/api_contract.md)
- [Feature schema](docs/feature_schema.md)

No open-source license has been selected. Public repository visibility does not grant a license to reuse the code.
