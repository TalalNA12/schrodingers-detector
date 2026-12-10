# Database design (proposed v0.1)

SQLite via SQLAlchemy; local database `storage/analyses.sqlite3`. Enable foreign keys for every connection. Use transactions for complete analysis writes and WAL where appropriate. Store timestamps in UTC and serialize as ISO 8601.

```mermaid
erDiagram
    SAMPLES ||--o{ ANALYSES : undergoes
    MODEL_VERSIONS o|--o{ ANALYSES : predicts
    ANALYSES ||--o{ ANALYST_NOTES : has
    SAMPLES {
        integer id PK
        string sha256 UK
        integer file_size
        string architecture
        datetime created_at
    }
    ANALYSES {
        integer id PK
        integer sample_id FK
        integer model_id FK
        string filename
        string status
        string prediction_status
        string verdict
        float ransomware_score
        json headers
        json sections
        json imports
        json feature_vector
        string feature_schema_version
        blob image_png
        float duration_ms
        datetime created_at
    }
    MODEL_VERSIONS {
        integer id PK
        string name
        string version
        string artifact_sha256
        string feature_schema_version
        json metrics
    }
    ANALYST_NOTES {
        integer id PK
        integer analysis_id FK
        text content
        datetime created_at
        datetime updated_at
    }
```

## Constraints and behavior

- SHA-256 is unique, lowercase 64 hex characters. Filename belongs to the submission/analysis, not the unique sample identity.
- Model name/version pair is unique. Model foreign key, verdict and score are nullable when inference is unavailable. Score range is 0 to 1; it is not automatically a calibrated probability.
- Analysis status: `complete` for persisted successful structural analysis. Invalid inputs or failed extraction return controlled errors and do not create complete records. Future failed-job logging can be separate.
- Prediction status: `not_evaluated`, `complete`, `error`. Only `complete` permits a non-null verdict and score; verdict values: `benign`, `ransomware`.
- Evidence and feature vectors are immutable after creation. Analyst notes support create/read/update/delete. Delete analysis cascades to notes; delete the sample identity only when no analyses reference it. Retain model metadata while referenced.
- Reuse a sample identity for duplicate SHA-256; create a new analysis for each successful submission. Flag duplicate submissions rather than silently returning stale predictions.
- Store only derived grayscale PNG (bounded 128x128), never the original binary. Keep database and exports local.
- Index analyses by sample_id and created_at; index notes by analysis_id. Add schema migrations in FYP-II if necessary; do not silently discard development data on schema changes.
