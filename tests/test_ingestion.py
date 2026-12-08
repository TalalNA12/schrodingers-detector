"""Tests for Module 1: Safe Binary Ingestion."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from backend.database.models import Sample
from backend.modules.ingestion import (
    EmptyInputError,
    InvalidPEError,
    MalformedPEError,
    PayloadTooLargeError,
    UnsupportedPEError,
    ingest_bytes,
    lookup_sample_identity,
    sanitize_filename,
)
from tests.pe_fixtures import build_synthetic_pe


def test_ingest_valid_pe32_and_pe32_plus_computes_sha256() -> None:
    pe32_bytes = build_synthetic_pe(is_pe64=False)
    pe64_bytes = build_synthetic_pe(is_pe64=True)

    res32 = ingest_bytes(pe32_bytes, "sample32.exe")
    res64 = ingest_bytes(pe64_bytes, "sample64.exe")

    assert res32.architecture == "PE32"
    assert res32.file_size == len(pe32_bytes)
    assert res32.sha256 == hashlib.sha256(pe32_bytes).hexdigest()
    assert res32.filename == "sample32.exe"
    assert res32.raw_bytes == pe32_bytes

    assert res64.architecture == "PE32+"
    assert res64.file_size == len(pe64_bytes)
    assert res64.sha256 == hashlib.sha256(pe64_bytes).hexdigest()


def test_empty_input_is_rejected() -> None:
    with pytest.raises(EmptyInputError) as exc_info:
        ingest_bytes(b"", "empty.exe")
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "EMPTY_FILE"


def test_non_pe_input_is_rejected() -> None:
    with pytest.raises(InvalidPEError) as exc_info:
        ingest_bytes(b"This is plain text, not a Windows PE executable." * 4, "notes.txt")
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "INVALID_PE"


def test_truncated_pe_input_is_rejected() -> None:
    pe_bytes = build_synthetic_pe()
    truncated = pe_bytes[: len(pe_bytes) - 128]

    with pytest.raises((InvalidPEError, MalformedPEError)) as exc_info:
        ingest_bytes(truncated, "truncated.exe")
    assert exc_info.value.status_code == 422


def test_malformed_section_out_of_bounds_is_rejected() -> None:
    pe_bytes = bytearray(build_synthetic_pe())
    # Corrupt SizeOfRawData of section 0 (located at 0x80 + 4 + 20 + 224 + 16)
    struct.pack_into("<I", pe_bytes, 0x80 + 4 + 20 + 224 + 16, 0x00FFFFFF)

    with pytest.raises(MalformedPEError) as exc_info:
        ingest_bytes(bytes(pe_bytes), "malformed.exe")
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "MALFORMED_PE"


def test_unsupported_pe_optional_magic_is_rejected() -> None:
    rom_pe = build_synthetic_pe(optional_magic_override=0x107)  # ROM image magic

    with pytest.raises(UnsupportedPEError) as exc_info:
        ingest_bytes(rom_pe, "rom.bin")
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "UNSUPPORTED_PE"


def test_exact_max_upload_size_boundary_and_oversized_rejection() -> None:
    pe_bytes = build_synthetic_pe()
    exact_limit = len(pe_bytes)

    accepted = ingest_bytes(pe_bytes, "exact.exe", max_upload_bytes=exact_limit)
    assert accepted.file_size == exact_limit

    with pytest.raises(PayloadTooLargeError) as exc_info:
        ingest_bytes(pe_bytes, "oversized.exe", max_upload_bytes=exact_limit - 1)
    assert exc_info.value.status_code == 413
    assert exc_info.value.code == "PAYLOAD_TOO_LARGE"


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        (r"C:\Windows\System32\calc.exe", "calc.exe"),
        ("evil\x00\r\nname.exe", "evilname.exe"),
        ("", "unnamed.bin"),
        ("..", "unnamed.bin"),
        ("." * 300, "." * 255),
    ],
)
def test_untrusted_filename_sanitization(raw_name: str, expected: str) -> None:
    assert sanitize_filename(raw_name) == expected


def test_ingestion_does_not_persist_raw_executable_to_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    pe_bytes = build_synthetic_pe()
    ingest_bytes(pe_bytes, "../../dropped.exe")
    assert list(tmp_path.iterdir()) == []


def test_lookup_sample_identity_for_deduplication(db_session: Session) -> None:
    pe_bytes = build_synthetic_pe()
    ingested = ingest_bytes(pe_bytes, "first.exe")

    assert lookup_sample_identity(db_session, ingested.sha256) is None

    sample = Sample(
        sha256=ingested.sha256,
        file_size=ingested.file_size,
        architecture=ingested.architecture,
    )
    db_session.add(sample)
    db_session.commit()

    found = lookup_sample_identity(db_session, ingested.sha256)
    assert found is not None
    assert found.sample_id == sample.id
    assert found.sha256 == ingested.sha256
    assert found.file_size == ingested.file_size
    assert found.architecture == "PE32"


def test_bytearray_input_accepted_and_oversized_rejected_before_copy() -> None:
    pe_buf = bytearray(build_synthetic_pe())
    accepted = ingest_bytes(pe_buf, "mutable.exe", max_upload_bytes=len(pe_buf))
    assert accepted.file_size == len(pe_buf)
    assert isinstance(accepted.raw_bytes, bytes)

    with pytest.raises(PayloadTooLargeError) as exc_info:
        ingest_bytes(pe_buf, "too_big.exe", max_upload_bytes=len(pe_buf) - 1)
    assert exc_info.value.status_code == 413


def test_incomplete_and_inconsistent_headers_rejected() -> None:
    base = build_synthetic_pe()

    # 1. Excessive NumberOfSections (> MAX_SECTIONS)
    too_many_sections = bytearray(base)
    struct.pack_into("<H", too_many_sections, 0x80 + 6, 300)
    with pytest.raises(MalformedPEError):
        ingest_bytes(bytes(too_many_sections), "many_sections.exe")

    # 2. SizeOfHeaders smaller than optional header + section table boundary
    bad_headers_size = bytearray(base)
    struct.pack_into("<I", bad_headers_size, 0x80 + 24 + 60, 128)
    with pytest.raises(MalformedPEError):
        ingest_bytes(bytes(bad_headers_size), "small_headers.exe")

    # 3. e_lfanew pointing beyond file bounds
    bad_lfanew = bytearray(base)
    struct.pack_into("<I", bad_lfanew, 0x3C, len(base) + 64)
    with pytest.raises(MalformedPEError):
        ingest_bytes(bytes(bad_lfanew), "bad_lfanew.exe")
