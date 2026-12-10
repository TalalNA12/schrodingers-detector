"""JSON forensic report generation from persisted analysis metadata."""

from __future__ import annotations

from backend.database.models import Analysis
from backend.schemas import build_analysis_detail_response


def build_json_report(analysis: Analysis, *, duplicate: bool) -> tuple[str, bytes]:
    """Build a downloadable JSON report from a persisted Analysis record.

    Excludes raw executable bytes, derived image bytes, secrets, and local paths.
    Returns ``(safe_attachment_filename, utf8_json_bytes)``.
    """
    detail = build_analysis_detail_response(analysis, duplicate=duplicate)
    payload_bytes = detail.model_dump_json(indent=2).encode("utf-8")
    safe_filename = f"analysis-{analysis.id}-{analysis.sample.sha256[:12]}.json"
    return safe_filename, payload_bytes
