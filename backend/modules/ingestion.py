"""Safe binary ingestion and validation for static PE analysis."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database.models import Sample
from backend.modules._pe_validation import PEValidationError, validate_and_open_pe

MAX_FILENAME_LENGTH = 255
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class IngestionError(Exception):
    """Structured validation error raised during binary ingestion."""

    def __init__(self, code: str, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class EmptyInputError(IngestionError):
    """Raised when an empty payload is submitted."""

    def __init__(self, message: str = "Submitted file is empty.") -> None:
        super().__init__(code="EMPTY_FILE", message=message, status_code=422)


class PayloadTooLargeError(IngestionError):
    """Raised when actual byte length exceeds the configured maximum."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            code="PAYLOAD_TOO_LARGE",
            message=f"File exceeds maximum allowed size of {max_bytes} bytes.",
            status_code=413,
        )


class InvalidPEError(IngestionError):
    """Raised when input is not a valid Windows PE executable."""

    def __init__(
        self, message: str = "File is not a supported PE executable."
    ) -> None:
        super().__init__(code="INVALID_PE", message=message, status_code=422)


class UnsupportedPEError(IngestionError):
    """Raised when a PE executable uses an unsupported optional header format."""

    def __init__(
        self,
        message: str = "Unsupported PE format; only PE32 and PE32+ are supported.",
    ) -> None:
        super().__init__(code="UNSUPPORTED_PE", message=message, status_code=422)


class MalformedPEError(IngestionError):
    """Raised when PE headers or sections are truncated or out of bounds."""

    def __init__(self, message: str = "PE structure is malformed or truncated.") -> None:
        super().__init__(code="MALFORMED_PE", message=message, status_code=422)


_ERROR_MAP: dict[str, type[IngestionError]] = {
    "INVALID_PE": InvalidPEError,
    "UNSUPPORTED_PE": UnsupportedPEError,
    "MALFORMED_PE": MalformedPEError,
}


@dataclass(frozen=True, slots=True)
class IngestedBinary:
    """Validated, in-memory binary metadata produced by safe ingestion."""

    sha256: str
    file_size: int
    architecture: Literal["PE32", "PE32+"]
    filename: str
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class SampleIdentity:
    """Existing sample identity metadata retrieved from the database."""

    sample_id: int
    sha256: str
    file_size: int
    architecture: str


def sanitize_filename(raw_filename: str | None) -> str:
    """Sanitize an untrusted filename for display-only metadata storage.

    Strips directory components, control characters, and bounds length.
    Never returns a filesystem path.
    """
    if not raw_filename:
        return "unnamed.bin"

    # Split on both POSIX and Windows separators regardless of host OS.
    basename = raw_filename.replace("\\", "/").split("/")[-1]
    cleaned = _CONTROL_CHARS_RE.sub("", basename).strip()
    if not cleaned or cleaned in {".", ".."}:
        return "unnamed.bin"
    return cleaned[:MAX_FILENAME_LENGTH]


def ingest_bytes(
    raw_bytes: bytes | bytearray,
    filename: str | None = None,
    *,
    max_upload_bytes: int | None = None,
) -> IngestedBinary:
    """Validate bounded PE bytes, compute SHA-256, and return typed metadata.

    This function validates input type and actual byte length before copying a
    bytearray, never writes raw executable bytes to disk, and never executes
    or dynamically loads the submitted payload.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise InvalidPEError("Binary payload must be bytes.")

    limit = max_upload_bytes if max_upload_bytes is not None else get_settings().max_upload_bytes
    if limit <= 0:
        raise ValueError("max_upload_bytes must be a positive integer.")

    file_size = len(raw_bytes)
    if file_size == 0:
        raise EmptyInputError()
    if file_size > limit:
        raise PayloadTooLargeError(limit)

    data = bytes(raw_bytes) if isinstance(raw_bytes, bytearray) else raw_bytes

    try:
        validated = validate_and_open_pe(data)
    except PEValidationError as exc:
        err_cls = _ERROR_MAP.get(exc.code, MalformedPEError)
        raise err_cls(exc.message) from exc

    try:
        architecture = validated.architecture
    finally:
        validated.pe.close()

    sha256 = hashlib.sha256(data).hexdigest()
    safe_name = sanitize_filename(filename)

    return IngestedBinary(
        sha256=sha256,
        file_size=file_size,
        architecture=architecture,
        filename=safe_name,
        raw_bytes=data,
    )


def lookup_sample_identity(session: Session, sha256: str) -> SampleIdentity | None:
    """Look up an existing Sample record by its lowercase SHA-256 hash."""
    sample = session.scalar(select(Sample).where(Sample.sha256 == sha256))
    if sample is None:
        return None
    return SampleIdentity(
        sample_id=sample.id,
        sha256=sample.sha256,
        file_size=sample.file_size,
        architecture=sample.architecture,
    )
