# Dependency Security Assessment Readiness (`SEC-13`)

> [!IMPORTANT]
> **Assessment Status**: **Incomplete / Pending Offline or Approved Advisory Audit**. No CVE database or external package advisory service was queried in this offline pass, and no vulnerability claims are fabricated.

## 1. Security-Relevant Pinned Dependencies
All versions below were verified directly against [requirements-lock.txt](../requirements-lock.txt) and the active `.venv` Python 3.12.0 environment (`pip check` passes with no broken requirements):

| Package | Pinned & Installed Version | Security Role in Prototype |
|---|---|---|
| `pefile` | `2024.8.26` | Parses untrusted Windows PE headers, sections, and import tables |
| `pillow` | `13.0.0` | Decodes/verifies derived 128x128 grayscale PNGs (`pipeline.py`) and future `binary_image.py` |
| `fastapi` | `0.165.0` | HTTP routing, OpenAPI generation, validation translation |
| `starlette` | `1.10.0` | ASGI middleware, `MultiPartParser` (`spool_max_size=1048576`), `run_in_threadpool` |
| `python-multipart` | `0.0.34` | Streaming multipart form-data parser used by `request.form()` |
| `lightgbm` | `4.7.0` | Native `.txt` model loading (`lgb.Booster(model_str=...)`) and offline training |
| `SQLAlchemy` | `2.1.9` | Parameterized SQLite ORM, transaction and constraint management |

## 2. Official Advisory Sources & Audit Checklist
Before processing real malicious binaries (`SEC-13` / `SEC-20`), the human developers must audit the pinned lockfile versions above against:
- **PyPA Advisory Database / OSV**: `https://osv.dev` / `https://github.com/pypa/advisory-database`
- **GitHub Security Advisories (GHSA)**: `https://github.com/advisories`
- **NVD (National Vulnerability Database)**: `https://nvd.nist.gov`
- **Automated lockfile scan (when authorized)**: `pip-audit -r requirements-lock.txt` in an approved environment.

### Audit Checklist
- [ ] Verify `pefile==2024.8.26` against known parser DoS / infinite-loop advisories.
- [ ] Verify `pillow==13.0.0` against PNG decoder / memory-allocation advisories.
- [ ] Verify `starlette==1.10.0` and `python-multipart==0.0.34` against multipart DoS / temp-file advisories.
- [ ] Verify `fastapi==0.165.0`, `lightgbm==4.7.0`, and `SQLAlchemy==2.1.9` against current CVEs.
- [ ] Record any required version bumps or compensating controls in [security_hardening.md](security_hardening.md).
