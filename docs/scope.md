# FYP-I Implementation Scope

## Milestone

- Release: v0.1.0-fyp1
- Target: 30% implementation
- Development duration: 7 days
- Sprint start: December 3, 2026
- Internal core completion target: December 7, 2026
- Target release: December 9, 2026

These dates represent the team's internal development plan.

## Objective

Deliver a functional vertical slice of Schrödinger's Detector

that demonstrates safe static PE analysis, live frontend/backend

communication, persistent database integration, and forensic

evidence visualization.

## Mandatory Implementation

### Module 1: Safe Binary Ingestion

- Accept supported Windows PE files.
- Enforce a maximum upload size.
- Validate PE file structure.
- Calculate SHA-256 hashes.
- Detect duplicate submissions.
- Reject invalid and unsupported files.
- Prevent intentional execution of submitted files.

### Module 2: Structural PE Feature Extraction

- Extract essential PE header information.
- Identify executable architecture.
- Extract section information.
- Calculate section Shannon entropy.
- Identify writable and executable section permissions.
- Extract imported DLLs and functions.
- Produce consistent numerical feature representations.

### Module 3: Binary Visualization

- Implement deterministic binary-to-grayscale conversion.
- Generate a standardized grayscale representation.
- Display the resulting image in the analyst dashboard.

CNN training is excluded from the mandatory milestone.

### Application Backend

- Functional FastAPI application.
- File analysis endpoints.
- Analysis history endpoints.
- Persistent SQLite database.
- Basic CRUD operations.
- Structured validation and error handling.

### Frontend

- Functional Streamlit dashboard.
- File submission interface.
- Analysis results view.
- Structural evidence visualization.
- Analysis history.
- Analyst note management.

### Reporting

- Structured JSON analysis report.
- File identity and extracted evidence.
- Model prediction information when available.
- Explicit analysis limitations.

### Documentation

- System architecture diagram.
- Database ERD.
- API contracts.
- Module boundaries.
- Installation and usage instructions.
- Test results.
- Actual prototype screenshots.

## Conditional ML Enhancement

The following tasks may proceed in parallel but must not block

completion of the mandatory prototype:

- RanDS dataset availability and metadata audit.
- Dataset manifest and partition preparation.
- Numerical feature schema definition.
- LightGBM training script.
- Preliminary model training.
- Held-out model evaluation.
- Live model inference integration.

Model training and inference depend on suitable data, an approved

analysis environment, hardware availability, and remaining time.

## Prediction Availability

Before a trained model is available, the system must explicitly

report that ransomware classification has not been performed.

No fabricated predictions, confidence scores, or evaluation

results are permitted.

Static structural evidence must not be presented as definitive

proof of ransomware or file safety.

## Deferred to FYP-II

- Full RanDS research-scale evaluation.
- 2D-CNN training.
- Feature fusion and compact feature selection.
- Matched-input classical and quantum benchmarking.
- SVM and MLP classification.
- Variational Quantum Classifier.
- Open-set family attribution.
- Advanced explainable AI.
- Grad-CAM and byte-region attribution.
- Comprehensive robustness and generalization experiments.
- PDF forensic reports.
- Advanced deployment and enterprise integration.

## Acceptance Criteria

The mandatory milestone is complete when:

- The frontend communicates with the actual backend.
- A harmless valid PE file can be submitted and analyzed.
- Invalid files are handled safely.
- Structural evidence is generated from real file contents.
- Binary visualization is generated correctly.
- Analysis results persist across application restarts.
- Basic CRUD operations function correctly.
- JSON reports contain actual analysis results.
- Automated tests verify the implemented functionality.
- Architecture, database design, and implementation evidence
  are documented.

The proposed scope is subject to supervisor acceptance as

satisfying the formal FYP-I 30% milestone.
