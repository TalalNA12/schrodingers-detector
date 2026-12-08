"""Tests for Module 2: Structural PE Feature Extraction (pe-v1)."""

from __future__ import annotations

import json
import math
import struct

import pytest

from backend.modules.pe_extractor import (
    CATEGORY_MAP_VERSION,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    PEExtractionError,
    calculate_shannon_entropy,
    extract_pe_features,
)
from tests.pe_fixtures import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    SyntheticSection,
    build_synthetic_pe,
)


def test_shannon_entropy_known_values() -> None:
    assert calculate_shannon_entropy(b"\x00" * 512) == 0.0
    assert calculate_shannon_entropy(bytes(range(256)) * 2) == 8.0
    assert calculate_shannon_entropy(b"") == 0.0


def test_feature_vector_ordering_count_and_json_serializable() -> None:
    assert len(FEATURE_NAMES) == 24
    pe_bytes = build_synthetic_pe(is_pe64=True)

    result = extract_pe_features(pe_bytes)

    assert result.feature_schema_version == FEATURE_SCHEMA_VERSION == "pe-v1"
    assert result.category_map_version == CATEGORY_MAP_VERSION == "pe-api-v1"
    assert result.architecture == "PE32+"
    assert tuple(result.feature_vector.keys()) == FEATURE_NAMES
    assert len(result.feature_vector) == 24

    for value in result.feature_vector.values():
        assert isinstance(value, (int, float))
        assert not isinstance(value, bool)
        assert math.isfinite(float(value))

    # Must be JSON-serializable without custom encoders.
    encoded = json.dumps(
        {
            "headers": result.headers,
            "sections": result.sections,
            "imports": result.imports,
            "feature_vector": result.feature_vector,
        }
    )
    assert isinstance(encoded, str)


def test_section_metadata_permissions_entropy_and_empty_section_handling() -> None:
    high_entropy_data = bytes(range(256)) * 2  # 512 bytes, entropy == 8.0
    zero_entropy_data = b"\x00" * 512  # 512 bytes, entropy == 0.0

    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        sections=[
            SyntheticSection(
                name=".text",
                data=zero_entropy_data,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                virtual_size=400,
            ),
            SyntheticSection(
                name=".rwx",
                data=high_entropy_data,
                characteristics=(
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
                ),
                virtual_size=600,
            ),
            SyntheticSection(
                name=".bss",
                data=b"",
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                virtual_size=1024,
            ),
        ],
    )

    result = extract_pe_features(pe_bytes)
    fv = result.feature_vector

    assert result.headers["architecture"] == "PE32"
    assert result.headers["machine"] == 0x014C
    assert result.headers["entry_point_rva"] == 0x1000
    assert result.headers["section_count"] == 3

    assert len(result.sections) == 3
    bss_sec = result.sections[2]
    assert bss_sec["name"] == ".bss"
    assert bss_sec["raw_size"] == 0
    assert bss_sec["entropy"] is None

    assert fv["is_pe64"] == 0
    assert fv["section_count"] == 3
    assert fv["readable_section_count"] == 3
    assert fv["writable_section_count"] == 2
    assert fv["executable_section_count"] == 2
    assert fv["wx_section_count"] == 1
    assert fv["max_section_entropy"] == 8.0
    assert fv["min_section_entropy"] == 0.0
    assert fv["mean_section_entropy"] == 4.0
    assert fv["high_entropy_section_count"] == 1
    assert fv["total_section_raw_size"] == 1024
    assert fv["total_section_virtual_size"] == 400 + 600 + 1024


def test_all_empty_sections_yields_zero_aggregate_entropy() -> None:
    pe_bytes = build_synthetic_pe(
        sections=[
            SyntheticSection(
                name=".bss",
                data=b"",
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                virtual_size=512,
            )
        ]
    )
    result = extract_pe_features(pe_bytes)
    fv = result.feature_vector

    assert result.sections[0]["entropy"] is None
    assert fv["mean_section_entropy"] == 0.0
    assert fv["max_section_entropy"] == 0.0
    assert fv["min_section_entropy"] == 0.0
    assert fv["high_entropy_section_count"] == 0


def test_import_extraction_and_category_counts() -> None:
    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        imports_by_dll=[
            ("KERNEL32.dll", ["CreateFileW", "VirtualAlloc", "GetLastError", 15]),
            ("kernel32.dll", ["WriteFile"]),  # case-insensitive duplicate DLL
            ("ADVAPI32.dll", ["CryptEncrypt", "RegOpenKeyExW"]),
        ],
    )

    result = extract_pe_features(pe_bytes)
    fv = result.feature_vector

    assert fv["imported_dll_count"] == 2  # kernel32.dll + advapi32.dll
    assert fv["imported_function_count"] == 7
    assert fv["ordinal_import_count"] == 1
    assert fv["crypto_import_count"] == 1
    assert fv["filesystem_import_count"] == 2
    assert fv["process_import_count"] == 1
    assert fv["registry_import_count"] == 1
    assert fv["other_import_count"] == 2  # GetLastError + ordinal 15

    ordinal_entries = [imp for imp in result.imports if imp["function_name"] is None]
    assert len(ordinal_entries) == 1
    assert ordinal_entries[0]["ordinal"] == 15
    assert ordinal_entries[0]["category"] == "other"


def test_deterministic_extraction_across_repeated_calls() -> None:
    pe_bytes = build_synthetic_pe(
        is_pe64=True,
        imports_by_dll=[("KERNEL32.dll", ["CreateFileA", "ExitProcess"])],
    )
    first = extract_pe_features(pe_bytes)
    second = extract_pe_features(pe_bytes)

    assert first == second


def test_malformed_import_directory_rva_is_rejected_not_zeroed() -> None:
    pe_bytes = bytearray(build_synthetic_pe(is_pe64=False))
    # DataDirectory[1] (import) is at opt_offset (0x80 + 24) + 96 + 8
    import_dir_offset = 0x80 + 24 + 96 + 8
    struct.pack_into("<II", pe_bytes, import_dir_offset, 0x7FFF0000, 40)

    with pytest.raises(PEExtractionError) as exc_info:
        extract_pe_features(bytes(pe_bytes))
    assert exc_info.value.code == "MALFORMED_PE"


def test_malformed_non_pe_bytes_rejected() -> None:
    with pytest.raises(PEExtractionError):
        extract_pe_features(b"not a PE file" * 10)


def test_validly_absent_imports_returns_zero_import_counts() -> None:
    pe_bytes = build_synthetic_pe(is_pe64=False, imports_by_dll=None)
    result = extract_pe_features(pe_bytes)

    assert result.imports == []
    assert result.feature_vector["imported_dll_count"] == 0
    assert result.feature_vector["imported_function_count"] == 0
    assert result.feature_vector["ordinal_import_count"] == 0
    assert result.feature_vector["other_import_count"] == 0


def test_malformed_import_thunks_raises_extraction_error_instead_of_zeroing() -> None:
    pe_bytes = bytearray(
        build_synthetic_pe(
            is_pe64=False,
            imports_by_dll=[("KERNEL32.dll", ["CreateFileW"])],
        )
    )
    # Corrupt OriginalFirstThunk and FirstThunk of the first descriptor in .idata
    # (.idata is section 1, starting at raw offset size_of_headers (0x200) + 512 (.text))
    idata_raw_offset = 0x200 + 512
    struct.pack_into("<I", pe_bytes, idata_raw_offset, 0x7FFF0000)
    struct.pack_into("<I", pe_bytes, idata_raw_offset + 16, 0x7FFF0000)

    with pytest.raises(PEExtractionError) as exc_info:
        extract_pe_features(bytes(pe_bytes))
    assert exc_info.value.code == "MALFORMED_PE"


def test_entropy_retains_full_floating_point_precision() -> None:
    # 300 zeros and 200 ones -> non-terminating binary entropy ~0.9709505944546686
    data = b"\x00" * 300 + b"\x01" * 200
    expected = -(0.6 * math.log2(0.6) + 0.4 * math.log2(0.4))

    entropy = calculate_shannon_entropy(data)
    assert entropy == pytest.approx(expected, rel=1e-12, abs=1e-12)
    assert entropy != round(expected, 6)


def test_excessive_section_count_rejected_before_expensive_parsing() -> None:
    pe_bytes = bytearray(build_synthetic_pe(is_pe64=False))
    struct.pack_into("<H", pe_bytes, 0x80 + 6, 300)

    with pytest.raises(PEExtractionError) as exc_info:
        extract_pe_features(bytes(pe_bytes))
    assert exc_info.value.code == "MALFORMED_PE"
