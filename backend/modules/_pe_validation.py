"""Internal shared PE header, bounds, and resource-limit validation."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Literal

import pefile

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
MAX_SECTIONS = 256
MAX_CUMULATIVE_SECTION_BYTES = 32 * 1024 * 1024  # 32 MiB cumulative section budget
MAX_REPEATED_SYMBOL = 120
MAX_SYMBOL_EXPORTS = 8192

_MIN_DOS_HEADER_SIZE = 64
_COFF_HEADER_SIZE = 20
_OPTIONAL_HEADER32_MIN_SIZE = 224
_OPTIONAL_HEADER64_MIN_SIZE = 240
_SECTION_HEADER_SIZE = 40


class PEValidationError(Exception):
    """Internal structured validation error mapped by callers."""

    def __init__(self, code: str, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class ValidatedPE:
    """Opened pefile handle and validated PE architecture."""

    pe: pefile.PE
    architecture: Literal["PE32", "PE32+"]
    section_count: int
    headers_size: int


def validate_and_open_pe(data: bytes) -> ValidatedPE:
    """Perform inexpensive pre-parse bounds checks, then open and validate PE headers.

    Callers are responsible for calling ``result.pe.close()`` in a ``finally`` block.
    """
    file_size = len(data)
    if file_size < _MIN_DOS_HEADER_SIZE or data[:2] != b"MZ":
        raise PEValidationError("INVALID_PE", "File is not a supported PE executable.")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < _MIN_DOS_HEADER_SIZE or e_lfanew + 4 + _COFF_HEADER_SIZE > file_size:
        raise PEValidationError("MALFORMED_PE", "PE header offset (e_lfanew) is out of bounds.")

    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PEValidationError("INVALID_PE", "File is not a supported PE executable.")

    coff_offset = e_lfanew + 4
    declared_sections = struct.unpack_from("<H", data, coff_offset + 2)[0]
    if declared_sections > MAX_SECTIONS:
        raise PEValidationError(
            "MALFORMED_PE",
            f"Section count {declared_sections} exceeds parser limit of {MAX_SECTIONS}.",
        )

    size_of_optional_header = struct.unpack_from("<H", data, coff_offset + 16)[0]
    opt_offset = coff_offset + _COFF_HEADER_SIZE
    if opt_offset + 2 > file_size:
        raise PEValidationError("MALFORMED_PE", "PE optional header is truncated.")

    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic == PE32_MAGIC:
        architecture: Literal["PE32", "PE32+"] = "PE32"
        min_opt_size = _OPTIONAL_HEADER32_MIN_SIZE
    elif magic == PE32_PLUS_MAGIC:
        architecture = "PE32+"
        min_opt_size = _OPTIONAL_HEADER64_MIN_SIZE
    else:
        raise PEValidationError(
            "UNSUPPORTED_PE",
            "Unsupported PE format; only PE32 and PE32+ are supported.",
        )

    if size_of_optional_header < min_opt_size:
        raise PEValidationError(
            "MALFORMED_PE",
            "PE optional header size is smaller than required for architecture.",
        )

    section_table_end = (
        opt_offset + size_of_optional_header + declared_sections * _SECTION_HEADER_SIZE
    )
    if section_table_end > file_size:
        raise PEValidationError("MALFORMED_PE", "PE optional header or section table is truncated.")

    pe: pefile.PE | None = None
    try:
        try:
            pe = pefile.PE(
                data=data,
                fast_load=True,
                max_symbol_exports=MAX_SYMBOL_EXPORTS,
                max_repeated_symbol=MAX_REPEATED_SYMBOL,
            )
        except pefile.PEFormatError as exc:
            raise PEValidationError("INVALID_PE", "File is not a supported PE executable.") from exc

        if (
            not hasattr(pe, "DOS_HEADER")
            or not hasattr(pe, "NT_HEADERS")
            or not hasattr(pe, "FILE_HEADER")
            or not hasattr(pe, "OPTIONAL_HEADER")
        ):
            raise PEValidationError("MALFORMED_PE", "Missing required PE headers.")

        headers_size = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        if headers_size < section_table_end or headers_size > file_size:
            raise PEValidationError("MALFORMED_PE", "PE SizeOfHeaders is inconsistent or out of bounds.")

        if len(pe.sections) != declared_sections:
            raise PEValidationError("MALFORMED_PE", "PE section table is truncated.")

        cumulative_raw_bytes = 0
        for section in pe.sections:
            raw_size = int(section.SizeOfRawData)
            raw_offset = int(section.PointerToRawData)
            virtual_size = int(section.Misc_VirtualSize)
            if raw_size < 0 or virtual_size < 0:
                raise PEValidationError("MALFORMED_PE", "Negative section size encountered.")
            if raw_size > 0 and (raw_offset < 0 or raw_offset + raw_size > file_size):
                raise PEValidationError("MALFORMED_PE", "PE section raw data exceeds file bounds.")
            cumulative_raw_bytes += raw_size
            if cumulative_raw_bytes > MAX_CUMULATIVE_SECTION_BYTES:
                raise PEValidationError(
                    "MALFORMED_PE",
                    "Cumulative section raw size exceeds processing budget "
                    f"of {MAX_CUMULATIVE_SECTION_BYTES} bytes.",
                )

        return ValidatedPE(
            pe=pe,
            architecture=architecture,
            section_count=declared_sections,
            headers_size=headers_size,
        )
    except Exception:
        if pe is not None:
            pe.close()
        raise
