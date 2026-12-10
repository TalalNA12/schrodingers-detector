"""Unit and Streamlit UI tests for the TY-3 submission and evidence dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from backend.modules.pe_extractor import FEATURE_NAMES
from frontend.api_client import BackendAPIError, DetectorAPIClient
from frontend.components.analysis_view import (
    PE_V1_FEATURE_ORDER,
    build_entropy_chart,
    build_feature_vector_dataframe,
    build_import_category_summary,
    build_imports_dataframe,
    build_sections_dataframe,
    escape_markdown,
    format_file_size,
    format_hex,
    format_section_permissions,
    sanitize_display_text,
)
from frontend.components.submit_view import execute_pe_submission, render_submit_view
from frontend.config import FrontendConfig
from tests.pe_fixtures import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    SyntheticSection,
    build_synthetic_pe,
)

_APP_PATH = Path(__file__).resolve().parent.parent / "frontend" / "app.py"


def test_formatting_helpers_handle_normal_and_edge_values() -> None:
    assert format_file_size(512) == "512 B"
    assert format_file_size(2048) == "2.00 KiB (2,048 B)"
    assert format_file_size(2 * 1024 * 1024) == "2.00 MiB (2,097,152 B)"
    assert format_file_size(None) == "N/A"
    assert format_file_size(-1) == "N/A"
    assert format_file_size(True) == "N/A"  # type: ignore[arg-type]

    assert format_hex(0x1000) == "0x1000"
    assert format_hex(None) == "N/A"
    assert format_hex(True) == "N/A"

    assert format_section_permissions({"readable": True, "writable": False, "executable": True}) == "R-X"
    assert format_section_permissions({"readable": True, "writable": True, "executable": True}) == "RWX"
    assert format_section_permissions({}) == "---"


def test_sections_imports_entropy_chart_and_feature_dataframes() -> None:
    sections = [
        {
            "name": ".text",
            "raw_offset": 0x400,
            "raw_size": 512,
            "virtual_size": 512,
            "entropy": 5.25,
            "readable": True,
            "writable": False,
            "executable": True,
        },
        {
            "name": ".packed",
            "raw_offset": 0x600,
            "raw_size": 512,
            "virtual_size": 512,
            "entropy": 7.85,
            "readable": True,
            "writable": True,
            "executable": True,
        },
        {
            "name": ".bss",
            "raw_offset": 0,
            "raw_size": 0,
            "virtual_size": 1024,
            "entropy": None,
            "readable": True,
            "writable": True,
            "executable": False,
        },
    ]

    sec_df = build_sections_dataframe(sections)
    assert list(sec_df["Section"]) == [".text", ".packed", ".bss"]
    assert list(sec_df["Entropy"]) == ["5.2500", "7.8500", "N/A (empty)"]
    assert list(sec_df["Permissions"]) == ["R-X", "RWX", "RW-"]
    assert list(sec_df["W+X"]) == [False, True, False]
    assert list(sec_df["High Entropy (>7.0)"]) == [False, True, False]

    fig = build_entropy_chart(sections)
    assert fig is not None
    assert len(fig.data) == 1
    assert list(fig.data[0].y) == [5.25, 7.85]
    assert build_entropy_chart([sections[2]]) is None

    imports = [
        {
            "dll_name": "ADVAPI32.dll",
            "function_name": "CryptEncrypt",
            "ordinal": None,
            "category": "crypto",
        },
        {
            "dll_name": "KERNEL32.dll",
            "function_name": None,
            "ordinal": 42,
            "category": "other",
        },
    ]
    imp_df = build_imports_dataframe(imports)
    assert list(imp_df["Function"]) == ["CryptEncrypt", "<ordinal>"]
    assert list(imp_df["Ordinal"]) == ["-", "42"]

    summary_df = build_import_category_summary(imports)
    counts = dict(zip(summary_df["Category"], summary_df["Count"], strict=True))
    assert counts == {
        "crypto": 1,
        "filesystem": 0,
        "process": 0,
        "registry": 0,
        "other": 1,
    }

    # Reverse key order to ensure build_feature_vector_dataframe restores pe-v1 ordering.
    reversed_vector = {name: idx for idx, name in reversed(list(enumerate(PE_V1_FEATURE_ORDER)))}
    fv_df = build_feature_vector_dataframe(reversed_vector)
    assert tuple(fv_df["Feature"]) == PE_V1_FEATURE_ORDER


def test_dashboard_renders_real_backend_analysis_and_edge_cases(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    high_entropy_bytes = bytes((i * 73) % 256 for i in range(512))
    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        sections=[
            SyntheticSection(
                name=".text",
                data=b"\x90" * 512,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            SyntheticSection(
                name=".packed",
                data=high_entropy_bytes,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
            ),
            SyntheticSection(
                name=".bss",
                data=b"",
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                virtual_size=1024,
            ),
        ],
        imports_by_dll=[
            ("ADVAPI32.dll", ["CryptEncrypt", "RegOpenKeyExW"]),
            ("KERNEL32.dll", ["CreateFileW", 9]),
        ],
    )

    post_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("dashboard_fixture.exe", pe_bytes, "application/octet-stream")},
    )
    assert post_resp.status_code == 201
    analysis_payload: dict[str, Any] = post_resp.json()

    img_resp = client.get(f"/api/v1/analyses/{analysis_payload['id']}/image")
    assert img_resp.status_code == 200
    png_bytes = img_resp.content

    monkeypatch.setattr(
        DetectorAPIClient,
        "get_health",
        lambda _self: {"status": "ok", "model_available": False},
    )

    # Render complete real backend payload with duplicate flag enabled.
    duplicate_payload = {**analysis_payload, "duplicate": True}
    app = AppTest.from_file(str(_APP_PATH))
    app.session_state["active_view"] = "Analyze Sample"
    app.session_state["latest_analysis"] = duplicate_payload
    app.session_state["latest_analysis_image"] = png_bytes
    app.session_state["latest_analysis_image_error"] = None
    app.run(timeout=10)

    assert not app.exception
    assert any(analysis_payload["sample"]["sha256"] in block.value for block in app.code)
    assert any("Not Evaluated" in info.value for info in app.info)
    assert any("Duplicate SHA-256" in info.value for info in app.info)
    assert any("Static analysis only" in warn.value for warn in app.warning)
    assert len(app.dataframe) >= 4

    # Render graceful minimal payload with no image and no imports.
    minimal_payload = {
        **analysis_payload,
        "duplicate": False,
        "image_available": False,
        "imports": [],
        "sections": [
            {
                "name": ".bss",
                "raw_offset": 0,
                "raw_size": 0,
                "virtual_size": 512,
                "entropy": None,
                "readable": True,
                "writable": False,
                "executable": False,
            }
        ],
    }
    edge_app = AppTest.from_file(str(_APP_PATH))
    edge_app.session_state["active_view"] = "Analyze Sample"
    edge_app.session_state["latest_analysis"] = minimal_payload
    edge_app.session_state["latest_analysis_image"] = None
    edge_app.session_state["latest_analysis_image_error"] = None
    edge_app.run(timeout=10)

    assert not edge_app.exception
    assert any("not available" in info.value.lower() for info in edge_app.info)
    assert any("no normal import" in info.value.lower() for info in edge_app.info)


def test_pe_v1_feature_order_matches_backend_extractor() -> None:
    assert PE_V1_FEATURE_ORDER == FEATURE_NAMES


def test_sanitize_display_text_and_escape_markdown() -> None:
    assert sanitize_display_text("../../evil_dir/sample\x00.exe") == "sample.exe"
    assert sanitize_display_text("C:\\temp\\..\\bad\nname.exe") == "badname.exe"
    assert sanitize_display_text("..") == "unnamed.bin"
    assert sanitize_display_text(None) == "unnamed.bin"

    escaped = escape_markdown("[click](http://evil)`code`$x$<b>_evil_")
    assert "\\[click\\]" in escaped
    assert "\\`code\\`" in escaped
    assert "\\$x\\$" in escaped
    assert "\\<b\\>" in escaped
    assert "\\_evil\\_" in escaped

    fig = build_entropy_chart(
        [{"name": "<b>.x\x00</b>", "entropy": 6.0}]
    )
    assert fig is not None
    assert fig.data[0].x[0] == "&lt;b&gt;.x&lt;/b&gt; (#1)"


def test_execute_pe_submission_success_error_cleanup_and_image_fallback() -> None:
    class _StubClient(DetectorAPIClient):
        def __init__(self, outcome: str) -> None:
            super().__init__(FrontendConfig(max_upload_bytes=1024))
            self._outcome = outcome

        def submit_analysis(self, filename: str, file_bytes: bytes) -> dict[str, Any]:
            if self._outcome == "invalid_pe":
                raise BackendAPIError(
                    "INVALID_PE",
                    "File is not a supported PE executable.",
                    status_code=422,
                )
            if self._outcome == "capacity":
                raise BackendAPIError(
                    "ANALYSIS_CAPACITY_EXHAUSTED",
                    "Analysis service is at capacity.",
                    status_code=503,
                )
            return {
                "id": 42,
                "status": "complete",
                "image_available": True,
                "duration_ms": 12.5,
            }

        def get_analysis_image(self, analysis_id: int) -> bytes | None:
            if self._outcome == "image_error":
                raise BackendAPIError("BACKEND_UNREACHABLE", "Connection refused")
            return b"\x89PNG\r\n\x1a\n"

    # 1. Success populates analysis and image
    state: dict[str, Any] = {}
    ok, msg = execute_pe_submission(
        _StubClient("ok"),
        filename="good.exe",
        raw_bytes=b"MZ\x90\x00",
        state=state,
    )
    assert ok is True
    assert "#42" in msg
    assert state["latest_analysis"]["id"] == 42
    assert state["latest_analysis_image"] == b"\x89PNG\r\n\x1a\n"
    assert state["latest_analysis_image_error"] is None

    # 2. Subsequent invalid PE submission clears stale analysis & image state
    ok_fail, err_msg = execute_pe_submission(
        _StubClient("invalid_pe"),
        filename="bad.txt",
        raw_bytes=b"plain text",
        state=state,
    )
    assert ok_fail is False
    assert "unsupported or malformed pe" in err_msg.lower()
    assert state["latest_analysis"] is None
    assert state["latest_analysis_image"] is None
    assert state["latest_analysis_image_error"] is None

    # 3. 503 capacity error yields retry guidance and keeps state clean
    state["latest_analysis"] = {"id": 99}
    ok_cap, cap_msg = execute_pe_submission(
        _StubClient("capacity"),
        filename="retry.exe",
        raw_bytes=b"MZ\x90\x00",
        state=state,
    )
    assert ok_cap is False
    assert "capacity" in cap_msg.lower()
    assert state["latest_analysis"] is None

    # 4. Image fetch failure preserves structural analysis and sets image_error
    ok_img_err, _ = execute_pe_submission(
        _StubClient("image_error"),
        filename="good.exe",
        raw_bytes=b"MZ\x90\x00",
        state=state,
    )
    assert ok_img_err is True
    assert state["latest_analysis"]["id"] == 42
    assert state["latest_analysis_image"] is None
    assert state["latest_analysis_image_error"] is not None


def test_render_submit_view_rejects_oversized_upload_without_reading_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import streamlit as st

    class _OversizedStubUpload:
        name = "../too_big.exe"
        size = 2048

        def getvalue(self) -> bytes:
            raise AssertionError("getvalue() must not be called for oversized upload")

    errors: list[str] = []
    texts: list[str] = []
    disabled_states: list[bool] = []

    monkeypatch.setattr(st, "subheader", lambda *_a, **_kw: None)
    monkeypatch.setattr(st, "caption", lambda *_a, **_kw: None)
    monkeypatch.setattr(st, "file_uploader", lambda *_a, **_kw: _OversizedStubUpload())
    monkeypatch.setattr(st, "text", lambda msg, **_kw: texts.append(str(msg)))
    monkeypatch.setattr(st, "error", lambda msg, **_kw: errors.append(str(msg)))
    monkeypatch.setattr(
        st,
        "button",
        lambda *_a, **kw: disabled_states.append(bool(kw.get("disabled"))) or False,
    )

    client = DetectorAPIClient(FrontendConfig(max_upload_bytes=1024))
    render_submit_view(client)

    assert texts == ["Selected: too_big.exe — 2.00 KiB (2,048 B)"]
    assert len(errors) == 1
    assert "exceeds" in errors[0].lower()
    assert disabled_states == [True]


def test_dashboard_handles_unknown_prediction_status_and_bool_numbers(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pe_bytes = build_synthetic_pe(is_pe64=False)
    resp = client.post(
        "/api/v1/analyses",
        files={"file": ("edge.exe", pe_bytes, "application/octet-stream")},
    )
    assert resp.status_code == 201
    payload = resp.json()
    payload["duration_ms"] = True
    payload["prediction"] = {
        "status": "unknown_status",
        "verdict": None,
        "ransomware_score": True,
        "model_version": None,
    }

    monkeypatch.setattr(
        DetectorAPIClient,
        "get_health",
        lambda _self: {"status": "ok", "model_available": False},
    )
    app = AppTest.from_file(str(_APP_PATH))
    app.session_state["active_view"] = "Analyze Sample"
    app.session_state["latest_analysis"] = payload
    app.session_state["latest_analysis_image"] = None
    app.run(timeout=10)

    assert not app.exception
    assert any("unknown_status" in info.value for info in app.info)

    # Complete prediction model_version inside inline code spans should not gain backslashes.
    payload["prediction"] = {
        "status": "complete",
        "verdict": "benign",
        "ransomware_score": 0.1234,
        "model_version": "lgbm-pe-v1:1.0",
    }
    complete_app = AppTest.from_file(str(_APP_PATH))
    complete_app.session_state["active_view"] = "Analyze Sample"
    complete_app.session_state["latest_analysis"] = payload
    complete_app.session_state["latest_analysis_image"] = None
    complete_app.run(timeout=10)

    assert not complete_app.exception
    assert any("`lgbm-pe-v1:1.0`" in warn.value for warn in complete_app.warning)
    captions = [cap.value for cap in complete_app.caption]
    assert any(
        "Files are analyzed statically without execution." in cap
        and "Raw executable uploads are not intentionally retained; temporary upload buffering may occur."
        in cap
        for cap in captions
    )
    assert not any("never executed or stored" in cap.lower() for cap in captions)
