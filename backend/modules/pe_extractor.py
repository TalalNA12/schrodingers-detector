"""Deterministic structural PE evidence and feature extraction (pe-v1)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal

import pefile

from backend.modules._pe_validation import (
    MAX_SECTIONS,
    PEValidationError,
    validate_and_open_pe,
)

FEATURE_SCHEMA_VERSION = "pe-v1"
CATEGORY_MAP_VERSION = "pe-api-v1"

MAX_IMPORT_ENTRIES = 10_000
MAX_IMPORT_DIRECTORY_BYTES = 1024 * 1024  # 1 MiB declared import directory bound

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000

FEATURE_NAMES: tuple[str, ...] = (
    "file_size",
    "is_pe64",
    "entry_point_rva",
    "image_size",
    "headers_size",
    "section_count",
    "readable_section_count",
    "writable_section_count",
    "executable_section_count",
    "wx_section_count",
    "mean_section_entropy",
    "max_section_entropy",
    "min_section_entropy",
    "high_entropy_section_count",
    "total_section_raw_size",
    "total_section_virtual_size",
    "imported_dll_count",
    "imported_function_count",
    "ordinal_import_count",
    "crypto_import_count",
    "filesystem_import_count",
    "process_import_count",
    "registry_import_count",
    "other_import_count",
)

# Mutually exclusive, case-insensitive exact API names mapped to categories.
_CRYPTO_APIS: frozenset[str] = frozenset(
    {
        "cryptencrypt",
        "cryptdecrypt",
        "cryptgenkey",
        "cryptgenrandom",
        "cryptacquirecontexta",
        "cryptacquirecontextw",
        "cryptcreatehash",
        "crypthashdata",
        "cryptderivekey",
        "cryptimportkey",
        "cryptexportkey",
        "bcryptencrypt",
        "bcryptdecrypt",
        "bcryptgenrandom",
        "bcryptopenalgorithmprovider",
        "bcryptgeneratesymmetrickey",
        "ncryptencrypt",
        "ncryptdecrypt",
    }
)

_FILESYSTEM_APIS: frozenset[str] = frozenset(
    {
        "createfilea",
        "createfilew",
        "readfile",
        "writefile",
        "deletefilea",
        "deletefilew",
        "movefilea",
        "movefilew",
        "movefileexa",
        "movefileexw",
        "copyfilea",
        "copyfilew",
        "findfirstfilea",
        "findfirstfilew",
        "findnextfilea",
        "findnextfilew",
        "getfileattributesa",
        "getfileattributesw",
        "setfileattributesa",
        "setfileattributesw",
        "getlogicaldrivestringsa",
        "getlogicaldrivestringsw",
        "getdrivetypea",
        "getdrivetypew",
        "setendoffile",
        "setfilepointer",
        "setfilepointerex",
    }
)

_PROCESS_APIS: frozenset[str] = frozenset(
    {
        "createprocessa",
        "createprocessw",
        "openprocess",
        "terminateprocess",
        "virtualalloc",
        "virtualallocex",
        "virtualprotect",
        "virtualprotectex",
        "writeprocessmemory",
        "readprocessmemory",
        "createremotethread",
        "createthread",
        "ntunmapviewofsection",
        "queueuserapc",
        "resumethread",
        "suspendthread",
        "getthreadcontext",
        "setthreadcontext",
        "shellexecutea",
        "shellexecutew",
        "winexec",
        "loadlibrarya",
        "loadlibraryw",
        "getprocaddress",
    }
)

_REGISTRY_APIS: frozenset[str] = frozenset(
    {
        "regopenkeyexa",
        "regopenkeyexw",
        "regcreatekeyexa",
        "regcreatekeyexw",
        "regsetvalueexa",
        "regsetvalueexw",
        "regqueryvalueexa",
        "regqueryvalueexw",
        "regdeletekeya",
        "regdeletekeyw",
        "regdeletevaluea",
        "regdeletevaluew",
        "regclosekey",
        "regenumkeyexa",
        "regenumkeyexw",
        "regenumvaluea",
        "regenumvaluew",
    }
)


class PEExtractionError(Exception):
    """Structured error raised when PE structural extraction fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class PEExtractionResult:
    """JSON-compatible structural evidence and ordered pe-v1 feature vector."""

    architecture: Literal["PE32", "PE32+"]
    headers: dict[str, Any]
    sections: list[dict[str, Any]]
    imports: list[dict[str, Any]]
    feature_vector: dict[str, int | float]
    feature_schema_version: str
    category_map_version: str


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0) for non-empty bytes."""
    total = len(data)
    if total == 0:
        return 0.0

    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    for count in counts:
        if count > 0:
            probability = count / total
            entropy -= probability * math.log2(probability)

    # Clamp negligible floating-point drift to [0.0, 8.0] while preserving precision.
    return min(8.0, max(0.0, entropy))


def categorize_import_api(function_name: str | None) -> str:
    """Map an imported API name to a deterministic, mutually exclusive category."""
    if not function_name:
        return "other"

    normalized = function_name.strip().lower()
    if normalized in _CRYPTO_APIS:
        return "crypto"
    if normalized in _FILESYSTEM_APIS:
        return "filesystem"
    if normalized in _PROCESS_APIS:
        return "process"
    if normalized in _REGISTRY_APIS:
        return "registry"
    return "other"


def _decode_pe_text(raw_value: bytes | None) -> str:
    if not raw_value:
        return ""
    return raw_value.split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()


def _validate_finite_vector(vector: dict[str, int | float]) -> None:
    if tuple(vector.keys()) != FEATURE_NAMES:
        raise PEExtractionError(
            "FEATURE_SCHEMA_MISMATCH",
            "Extracted feature vector keys do not match pe-v1 ordering.",
        )
    for key, value in vector.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise PEExtractionError(
                "INVALID_FEATURE_VALUE",
                f"Feature '{key}' must be an int or float.",
            )
        if not math.isfinite(float(value)):
            raise PEExtractionError(
                "NON_FINITE_FEATURE",
                f"Feature '{key}' is not finite.",
            )


def _parse_normal_imports(
    pe: pefile.PE,
    *,
    file_size: int,
    image_size: int,
) -> list[dict[str, Any]]:
    """Parse normal import directory, distinguishing absent vs malformed imports."""
    import_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
    data_dirs = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
    if import_idx >= len(data_dirs):
        return []

    import_dir = data_dirs[import_idx]
    import_rva = int(import_dir.VirtualAddress)
    import_size = int(import_dir.Size)

    # Genuinely absent normal import directory.
    if import_rva == 0 and import_size == 0:
        return []

    if import_rva == 0 or import_size < 20 or import_size > MAX_IMPORT_DIRECTORY_BYTES:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Declared normal import directory RVA or size is malformed.",
        )
    if import_rva >= image_size or import_rva + import_size > image_size:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Declared normal import directory exceeds image bounds.",
        )

    try:
        import_offset = pe.get_offset_from_rva(import_rva)
    except pefile.PEFormatError as exc:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Declared normal import directory RVA cannot be mapped.",
        ) from exc

    if import_offset < 0 or import_offset + 20 > file_size:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Declared normal import directory exceeds file bounds.",
        )

    warnings_before = len(pe.get_warnings())
    try:
        pe.parse_data_directories(directories=[import_idx])
    except pefile.PEFormatError as exc:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Failed to parse normal import directory.",
        ) from exc

    new_warnings = pe.get_warnings()[warnings_before:]
    for warning in new_warnings:
        lowered = warning.lower()
        if any(kw in lowered for kw in ("import", "repeated symbol", "thunk")):
            raise PEExtractionError(
                "MALFORMED_PE",
                f"Normal import directory parsing failed: {warning}",
            )

    import_entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
    if not import_entries:
        raise PEExtractionError(
            "MALFORMED_PE",
            "Normal import directory was declared but yielded no valid descriptors.",
        )

    imports_evidence: list[dict[str, Any]] = []
    for dll_entry in import_entries:
        raw_dll = getattr(dll_entry, "dll", None)
        if raw_dll == b"*invalid*":
            raise PEExtractionError(
                "MALFORMED_PE",
                "Normal import directory contains an invalid DLL name.",
            )

        dll_name = _decode_pe_text(raw_dll)
        dll_imports = getattr(dll_entry, "imports", None) or []
        if not dll_name or not dll_imports:
            raise PEExtractionError(
                "MALFORMED_PE",
                "Normal import descriptor is incomplete or missing imports.",
            )

        for imp in dll_imports:
            if len(imports_evidence) >= MAX_IMPORT_ENTRIES:
                raise PEExtractionError(
                    "MALFORMED_PE",
                    f"Import count exceeds parser limit of {MAX_IMPORT_ENTRIES}.",
                )

            is_ordinal_only = bool(getattr(imp, "import_by_ordinal", False))
            raw_name = getattr(imp, "name", None)
            ordinal_val = getattr(imp, "ordinal", None)
            ordinal_int = int(ordinal_val) if ordinal_val is not None else None

            if is_ordinal_only or not raw_name:
                function_name: str | None = None
                category = "other"
            else:
                function_name = _decode_pe_text(raw_name)
                category = categorize_import_api(function_name)

            imports_evidence.append(
                {
                    "dll_name": dll_name,
                    "function_name": function_name,
                    "ordinal": ordinal_int,
                    "category": category,
                }
            )

    return imports_evidence


def extract_pe_features(raw_bytes: bytes) -> PEExtractionResult:
    """Extract structural PE evidence and ordered pe-v1 numerical features."""
    if not isinstance(raw_bytes, bytes):
        raise PEExtractionError("MALFORMED_PE", "Input payload must be bytes.")

    file_size = len(raw_bytes)
    try:
        validated = validate_and_open_pe(raw_bytes)
    except PEValidationError as exc:
        raise PEExtractionError(exc.code, exc.message) from exc

    pe = validated.pe
    try:
        architecture = validated.architecture
        is_pe64 = 1 if architecture == "PE32+" else 0
        declared_sections = validated.section_count
        headers_size = validated.headers_size

        entry_point_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        image_size = int(pe.OPTIONAL_HEADER.SizeOfImage)

        headers: dict[str, Any] = {
            "architecture": architecture,
            "machine": int(pe.FILE_HEADER.Machine),
            "entry_point_rva": entry_point_rva,
            "image_size": image_size,
            "headers_size": headers_size,
            "section_count": declared_sections,
            "timestamp": int(pe.FILE_HEADER.TimeDateStamp),
            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
        }

        sections_evidence: list[dict[str, Any]] = []
        nonempty_entropies: list[float] = []
        entropy_cache: dict[tuple[int, int], float] = {}
        readable_count = 0
        writable_count = 0
        executable_count = 0
        wx_count = 0
        total_raw_size = 0
        total_virtual_size = 0

        for section in pe.sections:
            raw_offset = int(section.PointerToRawData)
            raw_size = int(section.SizeOfRawData)
            virtual_size = int(section.Misc_VirtualSize)
            characteristics = int(section.Characteristics)

            readable = bool(characteristics & _IMAGE_SCN_MEM_READ)
            writable = bool(characteristics & _IMAGE_SCN_MEM_WRITE)
            executable = bool(characteristics & _IMAGE_SCN_MEM_EXECUTE)

            if readable:
                readable_count += 1
            if writable:
                writable_count += 1
            if executable:
                executable_count += 1
            if writable and executable:
                wx_count += 1

            total_raw_size += raw_size
            total_virtual_size += virtual_size

            entropy: float | None
            if raw_size == 0:
                entropy = None
            else:
                slice_key = (raw_offset, raw_size)
                if slice_key in entropy_cache:
                    entropy = entropy_cache[slice_key]
                else:
                    section_bytes = raw_bytes[raw_offset : raw_offset + raw_size]
                    entropy = calculate_shannon_entropy(section_bytes)
                    entropy_cache[slice_key] = entropy
                nonempty_entropies.append(entropy)

            sections_evidence.append(
                {
                    "name": _decode_pe_text(section.Name),
                    "raw_offset": raw_offset,
                    "raw_size": raw_size,
                    "virtual_size": virtual_size,
                    "entropy": entropy,
                    "readable": readable,
                    "writable": writable,
                    "executable": executable,
                }
            )

        if nonempty_entropies:
            mean_entropy = sum(nonempty_entropies) / len(nonempty_entropies)
            max_entropy = max(nonempty_entropies)
            min_entropy = min(nonempty_entropies)
            high_entropy_count = sum(1 for val in nonempty_entropies if val > 7.0)
        else:
            mean_entropy = 0.0
            max_entropy = 0.0
            min_entropy = 0.0
            high_entropy_count = 0

        imports_evidence = _parse_normal_imports(
            pe,
            file_size=file_size,
            image_size=image_size,
        )

        unique_dlls = {
            imp["dll_name"].lower() for imp in imports_evidence if imp["dll_name"]
        }
        imported_function_count = len(imports_evidence)
        ordinal_import_count = sum(
            1 for imp in imports_evidence if imp["function_name"] is None
        )
        category_counts = {
            "crypto": 0,
            "filesystem": 0,
            "process": 0,
            "registry": 0,
            "other": 0,
        }
        for imp in imports_evidence:
            category_counts[imp["category"]] += 1

        feature_vector: dict[str, int | float] = {
            "file_size": file_size,
            "is_pe64": is_pe64,
            "entry_point_rva": entry_point_rva,
            "image_size": image_size,
            "headers_size": headers_size,
            "section_count": declared_sections,
            "readable_section_count": readable_count,
            "writable_section_count": writable_count,
            "executable_section_count": executable_count,
            "wx_section_count": wx_count,
            "mean_section_entropy": mean_entropy,
            "max_section_entropy": max_entropy,
            "min_section_entropy": min_entropy,
            "high_entropy_section_count": high_entropy_count,
            "total_section_raw_size": total_raw_size,
            "total_section_virtual_size": total_virtual_size,
            "imported_dll_count": len(unique_dlls),
            "imported_function_count": imported_function_count,
            "ordinal_import_count": ordinal_import_count,
            "crypto_import_count": category_counts["crypto"],
            "filesystem_import_count": category_counts["filesystem"],
            "process_import_count": category_counts["process"],
            "registry_import_count": category_counts["registry"],
            "other_import_count": category_counts["other"],
        }
        _validate_finite_vector(feature_vector)

        return PEExtractionResult(
            architecture=architecture,
            headers=headers,
            sections=sections_evidence,
            imports=imports_evidence,
            feature_vector=feature_vector,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            category_map_version=CATEGORY_MAP_VERSION,
        )
    finally:
        pe.close()


__all__ = [
    "CATEGORY_MAP_VERSION",
    "FEATURE_NAMES",
    "FEATURE_SCHEMA_VERSION",
    "MAX_IMPORT_ENTRIES",
    "MAX_SECTIONS",
    "PEExtractionError",
    "PEExtractionResult",
    "calculate_shannon_entropy",
    "categorize_import_api",
    "extract_pe_features",
]
