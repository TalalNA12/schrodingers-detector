# Isolated Analysis Worker Design Proposal (`SEC-01`, `SEC-02`, `SEC-03`, `SEC-18`)

> [!NOTE]
> **Design Proposal Only**: Process-level worker isolation is **not implemented** in the current FYP-I prototype. Currently, `POST /api/v1/analyses` executes `pefile` parsing in a bounded threadpool (`run_in_threadpool`, gated by `max_concurrent_analyses=2`), which improves event-loop responsiveness and limits concurrency but provides **no malware containment or OS-level isolation**.

## 1. Current Environment Constraints
- Development runs on Windows 11 (Python 3.12, `i5-1235U`, 8 GB RAM) inside a standard user virtual environment (`D:\FYP\schrodingers-detector\.venv`).
- A Python virtual environment is **not** a malware sandbox. A worker subprocess alone on a normal host OS does not prevent native parser exploits or host filesystem reads without OS-level restrictions.

## 2. Proposed Separate-Process Architecture
```text
FastAPI (app process, DB owner)
  └─> WorkerSupervisor (bounded concurrency gate)
        └─> Ephemeral Parser Subprocess (1 request = 1 short-lived worker)
              - Receives bounded raw bytes via stdin / anonymous pipe
              - Runs ingest_bytes() + extract_pe_features() (+ optional binary_image)
              - Writes JSON structural result (+ optional PNG) to stdout
              - Zero SQLite / filesystem / network access
```

- **Parser/DB separation**: Only the parent FastAPI process holds SQLite connections (`storage/analyses.sqlite3`). The parser worker is stateless and never touches the database, eliminating SQLite lock/corruption risks if a worker crashes or is killed.
- **Bounded IPC**: Parent writes at most `MAX_UPLOAD_BYTES` (`10 MiB`) to the worker's stdin pipe and reads a bounded JSON + PNG response (e.g., `<= 16 MiB` stdout cap) to prevent memory exhaustion via IPC.

## 3. Worker Lifecycle, Resource Limits & Recovery
- **Wall-clock & CPU timeout (`SEC-02`)**: Parent enforces a strict wall-clock deadline (e.g., `10–15s` via `proc.communicate(timeout=...)`) and terminates/kills the worker process tree on expiration.
- **Memory & CPU limits (`SEC-03`)**:
  - **Windows**: Assign the spawned worker to a Windows Job Object (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_JOB_MEMORY`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS=1`).
  - **Linux (lab/CI)**: Apply `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, and `RLIMIT_FSIZE=0` in `preexec_fn` (or systemd/container cgroups).
- **Failure & timeout recovery (`SEC-18`)**:
  - Non-zero worker exit, crash, malformed IPC output, or timeout triggers deterministic cleanup (`proc.kill()`, `proc.wait()`), leaves zero SQLite records (no DB transaction is even started until validated extraction returns), and returns a sanitized `422` or `503`/`500` error.

## 4. Approved Laboratory Deployment Prerequisites (`SEC-04`, `SEC-16`, `SEC-17`, `SEC-20`)
Before introducing real ransomware samples:
1. Dedicated isolated VM/lab environment with outbound networking disabled (`SEC-16`).
2. Low-privilege service/worker OS account with read-only code access and restricted `storage/` ACLs (`SEC-17`).
3. Completion and independent verification of `SEC-01`..`SEC-19` and sign-off on `SEC-20`.
