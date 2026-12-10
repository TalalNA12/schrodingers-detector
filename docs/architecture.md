# FYP-I Architecture (proposed contract v0.1)

```mermaid
flowchart TD
    U[Analyst] --> F[Streamlit frontend]
    F -->|HTTP loopback| A[FastAPI routes]
    A --> P[Analysis pipeline]
    P --> I[Bounded ingestion and validation]
    I --> E[PE extractor]
    I --> V[Grayscale image converter]
    E --> C[Optional LightGBM classifier]
    E --> R[Result assembly]
    V --> R
    C --> R
    R --> D[(SQLite)]
    A --> D
    A --> J[JSON report]
    T[Offline research training] --> M[Trusted model artifact]
    M --> C
```

## Boundaries

| Component | Interface / responsibility |
|---|---|
| frontend | HTTP API only; no direct database or parser access |
| backend/api | Validate requests, translate errors and return documented responses |
| backend/modules/ingestion.py | Bounded input, SHA-256, PE format validation |
| backend/modules/pe_extractor.py | Return structural evidence and versioned numerical vector |
| backend/modules/binary_image.py | Deterministic PNG generation; accepts bytes, returns PNG bytes |
| backend/modules/classifier.py | Optional trusted model; return explicit prediction status |
| backend/modules/pipeline.py | Coordinate processing and persistence |
| backend/database | SQLAlchemy models, transactions and CRUD |
| backend/modules/reporting.py | JSON report from persisted metadata |
| research | Offline dataset manifests, feature extraction, training and evaluation |

## Data and security

The frontend and backend bind to loopback. Develop using harmless fixtures only. Before real malware, require approved isolated lab, bounded worker resources, reviewed upload buffering and offline containment. Do not store raw executable payloads. A derived image is not a malware execution result; it is sensitive data and must remain local. No external scanning APIs.

The primary milestone is static analysis. Prediction status is separate from analysis status; a missing model does not invalidate successful extraction. FYP-II adds CNN embeddings, fusion, multiple classifiers, family attribution and XAI behind the existing boundaries.
