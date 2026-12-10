"""HTTP API client for communicating with the FastAPI backend."""

from __future__ import annotations

import re
from typing import Any

import requests

from frontend.config import FrontendConfig, get_frontend_config

_FILENAME_QUOTED_RE = re.compile(r'filename="([^"]+)"', re.IGNORECASE)
_FILENAME_UNQUOTED_RE = re.compile(r"filename=([^;\s]+)", re.IGNORECASE)


class BackendAPIError(Exception):
    """Structured error raised when backend API communication fails."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def parse_error_response(response: requests.Response) -> tuple[str, str]:
    """Extract (code, message) from backend ErrorResponse or FastAPI validation list."""
    fallback_code = f"HTTP_{response.status_code}"
    fallback_message = "Backend request failed."

    try:
        payload = response.json()
    except ValueError:
        return fallback_code, fallback_message

    if not isinstance(payload, dict):
        return fallback_code, fallback_message

    detail = payload.get("detail")
    if isinstance(detail, dict):
        code = str(detail.get("code") or fallback_code)
        message = str(detail.get("message") or fallback_message)
        return code, message

    if isinstance(detail, list) and detail:
        messages: list[str] = []
        for item in detail:
            if isinstance(item, dict):
                msg = item.get("msg")
                if msg:
                    messages.append(str(msg))
            elif item is not None:
                messages.append(str(item))
        joined = "; ".join(messages) if messages else "Request validation failed."
        return "VALIDATION_ERROR", joined

    if isinstance(detail, str) and detail.strip():
        return fallback_code, detail.strip()

    return fallback_code, fallback_message


def format_user_error(error: BackendAPIError) -> str:
    """Translate a BackendAPIError into clear analyst-facing guidance."""
    code = error.code
    if code == "ANALYSIS_CAPACITY_EXHAUSTED":
        return (
            "The analysis service is temporarily at concurrent capacity. "
            "Please wait a moment and retry your submission."
        )
    if code == "DATABASE_UNAVAILABLE":
        return (
            "The backend database service is currently unavailable. "
            "Please verify local storage and retry."
        )
    if code == "PAYLOAD_TOO_LARGE" or error.status_code == 413:
        return (
            "File exceeds the maximum allowed upload size (10 MiB). "
            "Please select a smaller PE executable."
        )
    if code in {"EMPTY_FILE", "INVALID_PE", "UNSUPPORTED_PE", "MALFORMED_PE"}:
        return f"Unsupported or malformed PE file: {error.message}"
    if code in {"BACKEND_UNREACHABLE", "REQUEST_TIMEOUT"}:
        return (
            "Could not reach the local FastAPI backend. "
            "Verify the backend service is running on loopback (127.0.0.1:8000)."
        )
    return error.message


def _extract_report_filename(content_disposition: str | None, analysis_id: int) -> str:
    """Safely extract and sanitize the attachment filename from Content-Disposition."""
    fallback = f"analysis-{analysis_id}.json"
    if not content_disposition:
        return fallback

    match = _FILENAME_QUOTED_RE.search(content_disposition) or _FILENAME_UNQUOTED_RE.search(
        content_disposition
    )
    if not match:
        return fallback

    raw_name = match.group(1).strip().strip('"').strip("'")
    basename = raw_name.replace("\\", "/").split("/")[-1].strip()
    if not basename or basename in {".", ".."}:
        return fallback
    return basename


class DetectorAPIClient:
    """HTTP client covering all REST endpoints defined in docs/api_contract.md."""

    def __init__(
        self,
        config: FrontendConfig | None = None,
        *,
        session: requests.Session | None = None,
    ) -> None:
        self.config = config or get_frontend_config()
        if session is not None:
            self._session = session
        else:
            default_session = requests.Session()
            # Never inherit HTTP_PROXY/HTTPS_PROXY for local loopback PE uploads.
            default_session.trust_env = False
            self._session = default_session
        self._base_url = self.config.api_base_url.rstrip("/")

    def _url(self, path: str) -> str:
        normalized = path if path.startswith("/") else f"/{path}"
        return f"{self._base_url}{normalized}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        effective_timeout = timeout if timeout is not None else self.config.timeout_seconds
        try:
            return self._session.request(
                method=method,
                url=self._url(path),
                timeout=effective_timeout,
                **kwargs,
            )
        except requests.Timeout as exc:
            raise BackendAPIError(
                "REQUEST_TIMEOUT",
                "Request to backend timed out.",
            ) from exc
        except requests.ConnectionError as exc:
            raise BackendAPIError(
                "BACKEND_UNREACHABLE",
                "Could not connect to the backend service.",
            ) from exc
        except requests.RequestException as exc:
            raise BackendAPIError(
                "REQUEST_ERROR",
                "HTTP request to backend failed.",
            ) from exc

    @staticmethod
    def _raise_for_error(response: requests.Response) -> None:
        code, message = parse_error_response(response)
        raise BackendAPIError(code, message, status_code=response.status_code)

    def _decode_json(self, response: requests.Response) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError as exc:
            raise BackendAPIError(
                "INVALID_RESPONSE",
                "Backend returned invalid JSON.",
                status_code=response.status_code,
            ) from exc
        if not isinstance(payload, dict):
            raise BackendAPIError(
                "INVALID_RESPONSE",
                "Backend returned an unexpected JSON shape.",
                status_code=response.status_code,
            )
        return payload

    def get_health(self) -> dict[str, Any]:
        """GET /health: verify backend readiness and model availability."""
        response = self._request("GET", "/health")
        if response.status_code != 200:
            self._raise_for_error(response)
        return self._decode_json(response)

    def submit_analysis(self, filename: str, file_bytes: bytes) -> dict[str, Any]:
        """POST /analyses: upload a PE file via multipart field 'file'."""
        if not isinstance(file_bytes, (bytes, bytearray)):
            raise BackendAPIError("INVALID_INPUT", "Uploaded file payload must be bytes.")

        payload_bytes = bytes(file_bytes)
        if len(payload_bytes) == 0:
            raise BackendAPIError("EMPTY_FILE", "Submitted file is empty.", status_code=422)
        if len(payload_bytes) > self.config.max_upload_bytes:
            raise BackendAPIError(
                "PAYLOAD_TOO_LARGE",
                f"File exceeds maximum allowed size of {self.config.max_upload_bytes} bytes.",
                status_code=413,
            )

        safe_label = filename.replace("\\", "/").split("/")[-1].strip() or "sample.bin"
        response = self._request(
            "POST",
            "/analyses",
            files={"file": (safe_label, payload_bytes, "application/octet-stream")},
            timeout=self.config.analysis_timeout_seconds,
        )
        if response.status_code != 201:
            self._raise_for_error(response)
        return self._decode_json(response)

    def list_analyses(self, *, limit: int = 20, offset: int = 0) -> dict[str, Any]:
        """GET /analyses: retrieve paginated analysis summaries (newest first)."""
        response = self._request(
            "GET",
            "/analyses",
            params={"limit": limit, "offset": offset},
        )
        if response.status_code != 200:
            self._raise_for_error(response)
        return self._decode_json(response)

    def get_analysis(self, analysis_id: int) -> dict[str, Any]:
        """GET /analyses/{id}: retrieve full persisted analysis detail."""
        response = self._request("GET", f"/analyses/{analysis_id}")
        if response.status_code != 200:
            self._raise_for_error(response)
        return self._decode_json(response)

    def get_analysis_image(self, analysis_id: int) -> bytes | None:
        """GET /analyses/{id}/image: return PNG bytes or None when IMAGE_UNAVAILABLE."""
        response = self._request("GET", f"/analyses/{analysis_id}/image")
        if response.status_code == 200:
            return response.content
        if response.status_code == 404:
            code, message = parse_error_response(response)
            if code == "IMAGE_UNAVAILABLE":
                return None
            raise BackendAPIError(code, message, status_code=404)
        self._raise_for_error(response)
        return None  # pragma: no cover

    def download_report(self, analysis_id: int) -> tuple[str, bytes]:
        """GET /analyses/{id}/report: download JSON report attachment bytes."""
        response = self._request("GET", f"/analyses/{analysis_id}/report")
        if response.status_code != 200:
            self._raise_for_error(response)
        filename = _extract_report_filename(
            response.headers.get("Content-Disposition")
            or response.headers.get("content-disposition"),
            analysis_id,
        )
        return filename, response.content

    def delete_analysis(self, analysis_id: int) -> None:
        """DELETE /analyses/{id}: delete an analysis and its associated notes."""
        response = self._request("DELETE", f"/analyses/{analysis_id}")
        if response.status_code != 204:
            self._raise_for_error(response)

    def create_note(self, analysis_id: int, content: str) -> dict[str, Any]:
        """POST /analyses/{id}/notes: attach a new analyst note."""
        response = self._request(
            "POST",
            f"/analyses/{analysis_id}/notes",
            json={"content": content},
        )
        if response.status_code != 201:
            self._raise_for_error(response)
        return self._decode_json(response)

    def update_note(self, note_id: int, content: str) -> dict[str, Any]:
        """PATCH /notes/{id}: update an existing analyst note."""
        response = self._request(
            "PATCH",
            f"/notes/{note_id}",
            json={"content": content},
        )
        if response.status_code != 200:
            self._raise_for_error(response)
        return self._decode_json(response)

    def delete_note(self, note_id: int) -> None:
        """DELETE /notes/{id}: remove an analyst note."""
        response = self._request("DELETE", f"/notes/{note_id}")
        if response.status_code != 204:
            self._raise_for_error(response)
