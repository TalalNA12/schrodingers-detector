# REST API contract (proposed v0.1)

Base URL: `http://127.0.0.1:8000/api/v1`. JSON except upload and image download. All examples are contract examples, not actual model results. Frontend and backend owners agree changes before implementation.

| Method | Path | Success | Purpose |
|---|---|---|---|
| GET | /health | 200 | Service health and model availability |
| POST | /analyses | 201 | Multipart file field `file`, analyze and persist |
| GET | /analyses | 200 | List summaries, limit (1–100, default 20), offset (default 0) |
| GET | /analyses/{id} | 200 | Full persisted result, including notes |
| GET | /analyses/{id}/image | 200 | Derived image/png |
| GET | /analyses/{id}/report | 200 | JSON report attachment |
| DELETE | /analyses/{id} | 204 | Delete analysis and associated notes |
| POST | /analyses/{id}/notes | 201 | Create note, JSON {content: string} |
| PATCH | /notes/{id} | 200 | Update note content |
| DELETE | /notes/{id} | 204 | Delete note |

## Upload

Maximum 10 MiB (10,485,760 bytes). Reject oversized requests with 413, unsupported/malformed PE with 422, unknown resource with 404, concurrent capacity saturation with 503 and unexpected internal failures with sanitized 500. Enforce limits during receipt, not merely after reading the entire body. Never use filename as a path. Frontend must also limit uploads. Parser failures must not expose tracebacks. Use harmless test fixtures until containment is verified.

### Concurrency limit (`POST /analyses`)

- **Configuration**: `MAX_CONCURRENT_ANALYSES` (default `2`, supported integer bounds `1`–`16`).
- **Admission**: Acquired non-blockingly before multipart form processing. Capacity is local to each backend application process; multi-process deployments require separate aggregate capacity coordination.
- **503 Response**: When simultaneous capacity is exhausted, the backend returns HTTP `503` in the standard `ErrorResponse` format with `detail.code = "ANALYSIS_CAPACITY_EXHAUSTED"` (`{"detail":{"code":"ANALYSIS_CAPACITY_EXHAUSTED","message":"Analysis service is at capacity. Please retry shortly."}}`).
- **Client behavior**: Present a temporary capacity message and allow the analyst to retry; do not classify `503` as invalid PE input.

## Result shape

```json
{
  "id": 1,
  "status": "complete",
  "sample": {"id": 1, "sha256": "<64 lowercase hex characters>", "filename": "fixture.exe", "file_size": 1024, "architecture": "PE32"},
  "duplicate": false,
  "headers": {},
  "sections": [],
  "imports": [],
  "feature_schema_version": "pe-v1",
  "feature_vector": {},
  "prediction": {"status": "not_evaluated", "verdict": null, "ransomware_score": null, "model_version": null},
  "image_available": true,
  "duration_ms": 0,
  "created_at": "2026-12-03T00:00:00Z",
  "notes": [],
  "limitations": ["Static analysis only; file safety is not established."]
}
```

Placeholder values above illustrate types only. Headers, sections, imports and vector must be populated from actual extraction. Section entries: `name`, `raw_offset`, `raw_size`, `virtual_size`, `entropy` (nullable for empty), `readable`, `writable`, `executable`. Import entries: `dll_name`, `function_name` (nullable for ordinal-only), `ordinal` (nullable), `category`. Header evidence includes architecture, machine, entry_point_rva, image_size, headers_size, section_count. Notes: `id`, `analysis_id`, `content`, `created_at`, `updated_at`. Note content 1–2000 characters after trimming.

List response: `{"items": [...], "total": 0, "limit": 20, "offset": 0}`; items contain id, sample identity, status, prediction, created_at and duration_ms; newest first. Health response: `{"status":"ok","model_available":false}`; false is normal before model integration.

Errors: `{"detail":{"code":"INVALID_PE","message":"File is not a supported PE executable."}}`; standard FastAPI validation errors may use its usual 422 detail list. UI handles both shapes. No fake scores; inference errors can preserve a successful structural result with prediction status `error`.

JSON report uses the full persisted result, excludes raw payload and image bytes. UI retrieves the image separately. Delete endpoints return empty body. All routes are local-only during FYP-I.
