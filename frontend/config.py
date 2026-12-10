"""Runtime configuration for the Schrödinger's Detector Streamlit frontend."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_API_BASE_URL: str = "http://127.0.0.1:8000/api/v1"
DEFAULT_MAX_UPLOAD_BYTES: int = 10 * 1024 * 1024  # 10 MiB
DEFAULT_TIMEOUT_SECONDS: float = 30.0
DEFAULT_ANALYSIS_TIMEOUT_SECONDS: float = 60.0
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True, slots=True)
class FrontendConfig:
    """Validated HTTP client and upload settings for the Streamlit UI."""

    api_base_url: str = DEFAULT_API_BASE_URL
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    analysis_timeout_seconds: float = DEFAULT_ANALYSIS_TIMEOUT_SECONDS


def _parse_positive_int(raw_value: str | None, *, default: int, name: str) -> int:
    if raw_value is None or not raw_value.strip():
        return default
    try:
        parsed = int(raw_value.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer.") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return parsed


def _parse_positive_float(raw_value: str | None, *, default: float, name: str) -> float:
    if raw_value is None or not raw_value.strip():
        return default
    try:
        parsed = float(raw_value.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive finite number.") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ValueError(f"{name} must be a positive finite number.")
    return parsed


def get_frontend_config() -> FrontendConfig:
    """Load validated frontend settings from environment variables."""
    raw_url = os.environ.get("API_BASE_URL", DEFAULT_API_BASE_URL).strip().rstrip("/")
    parsed_url = urlsplit(raw_url)
    hostname = (parsed_url.hostname or "").lower()
    if (
        not raw_url
        or parsed_url.scheme not in {"http", "https"}
        or not parsed_url.netloc
        or hostname not in _LOOPBACK_HOSTS
    ):
        raise ValueError(
            "API_BASE_URL must be an http:// or https:// URL targeting a loopback host "
            "(127.0.0.1, localhost, or ::1)."
        )

    max_upload_bytes = _parse_positive_int(
        os.environ.get("MAX_UPLOAD_BYTES"),
        default=DEFAULT_MAX_UPLOAD_BYTES,
        name="MAX_UPLOAD_BYTES",
    )
    timeout_seconds = _parse_positive_float(
        os.environ.get("API_TIMEOUT_SECONDS"),
        default=DEFAULT_TIMEOUT_SECONDS,
        name="API_TIMEOUT_SECONDS",
    )
    analysis_timeout_seconds = _parse_positive_float(
        os.environ.get("ANALYSIS_TIMEOUT_SECONDS"),
        default=DEFAULT_ANALYSIS_TIMEOUT_SECONDS,
        name="ANALYSIS_TIMEOUT_SECONDS",
    )

    return FrontendConfig(
        api_base_url=raw_url,
        max_upload_bytes=max_upload_bytes,
        timeout_seconds=timeout_seconds,
        analysis_timeout_seconds=analysis_timeout_seconds,
    )
