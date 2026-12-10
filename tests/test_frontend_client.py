"""Unit and smoke tests for frontend configuration, HTTP client, and Streamlit foundation."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest
import requests
from streamlit.testing.v1 import AppTest

from frontend.api_client import (
    BackendAPIError,
    DetectorAPIClient,
    format_user_error,
    parse_error_response,
)
from frontend.config import (
    DEFAULT_API_BASE_URL,
    DEFAULT_MAX_UPLOAD_BYTES,
    FrontendConfig,
    get_frontend_config,
)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_FRONTEND_DIR = _PROJECT_ROOT / "frontend"


def _make_response(
    status_code: int,
    *,
    json_body: Any = None,
    content: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.headers.update(headers or {})
    if content is not None:
        resp._content = content
    elif json_body is not None:
        resp._content = json.dumps(json_body).encode("utf-8")
        resp.headers.setdefault("Content-Type", "application/json")
    else:
        resp._content = b""
    return resp


class _MockSession(requests.Session):
    def __init__(self, responses: list[requests.Response] | None = None) -> None:
        super().__init__()
        self._responses = list(responses or [])
        self.calls: list[dict[str, Any]] = []
        self.raise_exc: Exception | None = None

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        if self.raise_exc is not None:
            raise self.raise_exc
        if not self._responses:
            raise AssertionError("Unexpected HTTP request with no mocked response.")
        return self._responses.pop(0)


def test_frontend_config_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("API_BASE_URL", "MAX_UPLOAD_BYTES", "API_TIMEOUT_SECONDS", "ANALYSIS_TIMEOUT_SECONDS"):
        monkeypatch.delenv(var, raising=False)

    default_cfg = get_frontend_config()
    assert default_cfg.api_base_url == DEFAULT_API_BASE_URL
    assert default_cfg.max_upload_bytes == DEFAULT_MAX_UPLOAD_BYTES

    monkeypatch.setenv("API_BASE_URL", "http://127.0.0.1:9000/api/v1/")
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "2048")
    monkeypatch.setenv("API_TIMEOUT_SECONDS", "12.5")
    monkeypatch.setenv("ANALYSIS_TIMEOUT_SECONDS", "45")

    custom_cfg = get_frontend_config()
    assert custom_cfg.api_base_url == "http://127.0.0.1:9000/api/v1"
    assert custom_cfg.max_upload_bytes == 2048
    assert custom_cfg.timeout_seconds == 12.5
    assert custom_cfg.analysis_timeout_seconds == 45.0

    monkeypatch.setenv("API_BASE_URL", "http://localhost:8000/api/v1/")
    assert get_frontend_config().api_base_url == "http://localhost:8000/api/v1"

    monkeypatch.setenv("API_BASE_URL", "http://[::1]:8000/api/v1")
    assert get_frontend_config().api_base_url == "http://[::1]:8000/api/v1"

    for bad_url in ("ftp://invalid", "https://example.com/api/v1", "http://:8000"):
        monkeypatch.setenv("API_BASE_URL", bad_url)
        with pytest.raises(ValueError, match="API_BASE_URL"):
            get_frontend_config()

    monkeypatch.setenv("API_BASE_URL", DEFAULT_API_BASE_URL)
    for bad_timeout in ("nan", "inf", "-inf", "0"):
        monkeypatch.setenv("API_TIMEOUT_SECONDS", bad_timeout)
        with pytest.raises(ValueError, match="API_TIMEOUT_SECONDS"):
            get_frontend_config()
    monkeypatch.delenv("API_TIMEOUT_SECONDS", raising=False)

    monkeypatch.setenv("MAX_UPLOAD_BYTES", "-5")
    with pytest.raises(ValueError, match="MAX_UPLOAD_BYTES"):
        get_frontend_config()


def test_default_api_client_session_disables_env_proxies() -> None:
    default_client = DetectorAPIClient(FrontendConfig())
    assert default_client._session.trust_env is False


def test_api_client_covers_all_ten_contract_endpoints() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\nfake"
    report_bytes = b'{"id": 7, "status": "complete"}'
    session = _MockSession(
        [
            _make_response(200, json_body={"status": "ok", "model_available": False}),
            _make_response(201, json_body={"id": 7, "status": "complete"}),
            _make_response(200, json_body={"items": [{"id": 7}], "total": 1, "limit": 10, "offset": 5}),
            _make_response(200, json_body={"id": 7, "notes": []}),
            _make_response(200, content=png_bytes, headers={"Content-Type": "image/png"}),
            _make_response(
                200,
                content=report_bytes,
                headers={"Content-Disposition": 'attachment; filename="../../analysis-7-abcdef.json"'},
            ),
            _make_response(204),
            _make_response(201, json_body={"id": 11, "analysis_id": 7, "content": "note"}),
            _make_response(200, json_body={"id": 11, "analysis_id": 7, "content": "updated"}),
            _make_response(204),
        ]
    )
    client = DetectorAPIClient(FrontendConfig(), session=session)

    assert client.get_health() == {"status": "ok", "model_available": False}
    assert client.submit_analysis("../dir/fixture.exe", b"MZ\x90\x00") == {"id": 7, "status": "complete"}
    assert client.list_analyses(limit=10, offset=5)["total"] == 1
    assert client.get_analysis(7)["id"] == 7
    assert client.get_analysis_image(7) == png_bytes
    report_name, report_payload = client.download_report(7)
    assert report_name == "analysis-7-abcdef.json"
    assert report_payload == report_bytes
    client.delete_analysis(7)
    assert client.create_note(7, "note")["id"] == 11
    assert client.update_note(11, "updated")["content"] == "updated"
    client.delete_note(11)

    expected_calls = [
        ("GET", "http://127.0.0.1:8000/api/v1/health"),
        ("POST", "http://127.0.0.1:8000/api/v1/analyses"),
        ("GET", "http://127.0.0.1:8000/api/v1/analyses"),
        ("GET", "http://127.0.0.1:8000/api/v1/analyses/7"),
        ("GET", "http://127.0.0.1:8000/api/v1/analyses/7/image"),
        ("GET", "http://127.0.0.1:8000/api/v1/analyses/7/report"),
        ("DELETE", "http://127.0.0.1:8000/api/v1/analyses/7"),
        ("POST", "http://127.0.0.1:8000/api/v1/analyses/7/notes"),
        ("PATCH", "http://127.0.0.1:8000/api/v1/notes/11"),
        ("DELETE", "http://127.0.0.1:8000/api/v1/notes/11"),
    ]
    assert [(c["method"], c["url"]) for c in session.calls] == expected_calls
    # Verify sanitized upload filename in multipart payload.
    assert session.calls[1]["kwargs"]["files"]["file"][0] == "fixture.exe"


def test_get_analysis_image_handles_unavailable_vs_missing_analysis() -> None:
    session = _MockSession(
        [
            _make_response(
                404,
                json_body={"detail": {"code": "IMAGE_UNAVAILABLE", "message": "No image"}},
            ),
            _make_response(
                404,
                json_body={"detail": {"code": "ANALYSIS_NOT_FOUND", "message": "Missing"}},
            ),
        ]
    )
    client = DetectorAPIClient(FrontendConfig(), session=session)

    assert client.get_analysis_image(1) is None

    with pytest.raises(BackendAPIError) as exc_info:
        client.get_analysis_image(999)
    assert exc_info.value.code == "ANALYSIS_NOT_FOUND"
    assert exc_info.value.status_code == 404


def test_client_side_upload_validation_rejects_empty_and_oversized_without_http() -> None:
    session = _MockSession([])
    client = DetectorAPIClient(FrontendConfig(max_upload_bytes=16), session=session)

    with pytest.raises(BackendAPIError) as empty_exc:
        client.submit_analysis("empty.exe", b"")
    assert empty_exc.value.code == "EMPTY_FILE"
    assert empty_exc.value.status_code == 422

    with pytest.raises(BackendAPIError) as big_exc:
        client.submit_analysis("big.exe", b"A" * 17)
    assert big_exc.value.code == "PAYLOAD_TOO_LARGE"
    assert big_exc.value.status_code == 413

    assert session.calls == []


def test_error_parsing_network_failures_and_user_formatting() -> None:
    # FastAPI validation list shape
    resp_422_list = _make_response(
        422,
        json_body={"detail": [{"loc": ["body", "content"], "msg": "Field required"}]},
    )
    assert parse_error_response(resp_422_list) == ("VALIDATION_ERROR", "Field required")

    # Non-JSON error body
    resp_500_text = _make_response(500, content=b"Internal Server Error")
    assert parse_error_response(resp_500_text) == ("HTTP_500", "Backend request failed.")

    # 503 capacity exhaustion must NOT be presented as an invalid PE
    capacity_session = _MockSession(
        [
            _make_response(
                503,
                json_body={
                    "detail": {
                        "code": "ANALYSIS_CAPACITY_EXHAUSTED",
                        "message": "Analysis service is at capacity.",
                    }
                },
            )
        ]
    )
    client = DetectorAPIClient(FrontendConfig(), session=capacity_session)
    with pytest.raises(BackendAPIError) as cap_exc:
        client.submit_analysis("sample.exe", b"MZ")
    cap_msg = format_user_error(cap_exc.value)
    assert "capacity" in cap_msg.lower()
    assert "retry" in cap_msg.lower()
    assert "invalid pe" not in cap_msg.lower()

    # 503 database unavailability must not be mislabeled as analysis capacity
    db_err = BackendAPIError(
        "DATABASE_UNAVAILABLE",
        "Database service is unavailable.",
        status_code=503,
    )
    db_msg = format_user_error(db_err)
    assert "database" in db_msg.lower()
    assert "capacity" not in db_msg.lower()

    # Connection error
    conn_session = _MockSession()
    conn_session.raise_exc = requests.ConnectionError("refused")
    conn_client = DetectorAPIClient(FrontendConfig(), session=conn_session)
    with pytest.raises(BackendAPIError) as conn_exc:
        conn_client.get_health()
    assert conn_exc.value.code == "BACKEND_UNREACHABLE"
    assert "backend" in format_user_error(conn_exc.value).lower()

    # Timeout
    timeout_session = _MockSession()
    timeout_session.raise_exc = requests.Timeout("timed out")
    timeout_client = DetectorAPIClient(FrontendConfig(), session=timeout_session)
    with pytest.raises(BackendAPIError) as to_exc:
        timeout_client.get_health()
    assert to_exc.value.code == "REQUEST_TIMEOUT"


def test_frontend_respects_architecture_boundaries_no_db_or_pe_imports() -> None:
    forbidden_prefixes = ("pefile", "sqlalchemy", "backend.database", "backend.modules")
    py_files = list(_FRONTEND_DIR.rglob("*.py"))
    assert py_files, "Expected frontend Python files to exist."

    for file_path in py_files:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"Forbidden import '{alias.name}' in {file_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"Forbidden import '{node.module}' in {file_path}"
                )


def test_streamlit_app_smoke_connected_and_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        DetectorAPIClient,
        "get_health",
        lambda _self: {"status": "ok", "model_available": False},
    )
    app = AppTest.from_file(str(_FRONTEND_DIR / "app.py")).run(timeout=10)
    assert not app.exception
    assert any("Schrödinger's Detector" in elem.value for elem in app.title)
    assert any("Connected" in elem.value for elem in app.sidebar.success)

    def _offline_health(_self: DetectorAPIClient) -> dict[str, Any]:
        raise BackendAPIError("BACKEND_UNREACHABLE", "Connection refused")

    monkeypatch.setattr(DetectorAPIClient, "get_health", _offline_health)
    offline_app = AppTest.from_file(str(_FRONTEND_DIR / "app.py")).run(timeout=10)
    assert not offline_app.exception
    assert any("Backend Unavailable" in elem.value for elem in offline_app.sidebar.error)

    monkeypatch.setenv("API_BASE_URL", "https://example.com/api/v1")
    bad_cfg_app = AppTest.from_file(str(_FRONTEND_DIR / "app.py")).run(timeout=10)
    assert not bad_cfg_app.exception
    assert any("Invalid frontend configuration" in err.value for err in bad_cfg_app.error)
