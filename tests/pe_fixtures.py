"""In-memory synthetic PE32/PE32+ fixture builder for automated tests.

Generates harmless, non-executed PE byte buffers using struct packing only.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


@dataclass(frozen=True, slots=True)
class SyntheticSection:
    """Definition for a synthetic PE section."""

    name: str
    data: bytes
    characteristics: int
    virtual_size: int | None = None


def _align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def _build_import_section(
    *,
    section_rva: int,
    imports_by_dll: list[tuple[str, list[str | int]]],
    is_pe64: bool,
) -> tuple[bytes, int]:
    """Build a valid .idata section payload and return (bytes, import_dir_size)."""
    thunk_fmt = "<Q" if is_pe64 else "<I"
    thunk_size = 8 if is_pe64 else 4
    ordinal_flag = (1 << 63) if is_pe64 else (1 << 31)

    descriptor_count = len(imports_by_dll) + 1  # +1 null terminator descriptor
    descriptor_table_size = descriptor_count * 20

    # Layout: [descriptors][thunks per dll][strings & IMAGE_IMPORT_BY_NAME]
    thunk_offsets: list[int] = []
    cursor = descriptor_table_size
    for _dll, entries in imports_by_dll:
        thunk_offsets.append(cursor)
        cursor += (len(entries) + 1) * thunk_size

    buf = bytearray(cursor)
    string_blob = bytearray()

    def append_blob(raw: bytes) -> int:
        rva = section_rva + cursor + len(string_blob)
        string_blob.extend(raw)
        if len(string_blob) % 2 != 0:
            string_blob.append(0)
        return rva

    for idx, (dll_name, entries) in enumerate(imports_by_dll):
        dll_name_rva = append_blob(dll_name.encode("ascii") + b"\x00")
        oft_rva = section_rva + thunk_offsets[idx]

        struct.pack_into(
            "<IIIII",
            buf,
            idx * 20,
            oft_rva,  # OriginalFirstThunk
            0,  # TimeDateStamp
            0,  # ForwarderChain
            dll_name_rva,  # Name RVA
            oft_rva,  # FirstThunk
        )

        thunk_pos = thunk_offsets[idx]
        for entry in entries:
            if isinstance(entry, int):
                thunk_val = ordinal_flag | entry
            else:
                by_name_rva = append_blob(struct.pack("<H", 0) + entry.encode("ascii") + b"\x00")
                thunk_val = by_name_rva
            struct.pack_into(thunk_fmt, buf, thunk_pos, thunk_val)
            thunk_pos += thunk_size

    buf.extend(string_blob)
    padded = bytes(buf).ljust(_align_up(len(buf), 0x200), b"\x00")
    return padded, descriptor_table_size


def build_synthetic_pe(
    *,
    is_pe64: bool = False,
    sections: list[SyntheticSection] | None = None,
    imports_by_dll: list[tuple[str, list[str | int]]] | None = None,
    optional_magic_override: int | None = None,
) -> bytes:
    """Construct a minimal, structurally valid PE32 or PE32+ byte buffer."""
    if sections is None:
        sections = [
            SyntheticSection(
                name=".text",
                data=b"\x90" * 512,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                virtual_size=512,
            )
        ]

    all_sections = list(sections)
    import_rva = 0
    import_size = 0

    if imports_by_dll:
        idata_rva = (1 + len(all_sections)) * 0x1000
        idata_bytes, import_size = _build_import_section(
            section_rva=idata_rva,
            imports_by_dll=imports_by_dll,
            is_pe64=is_pe64,
        )
        import_rva = idata_rva
        all_sections.append(
            SyntheticSection(
                name=".idata",
                data=idata_bytes,
                characteristics=IMAGE_SCN_MEM_READ,
                virtual_size=len(idata_bytes),
            )
        )

    e_lfanew = 0x80
    size_of_optional_header = 240 if is_pe64 else 224
    headers_raw_end = e_lfanew + 4 + 20 + size_of_optional_header + len(all_sections) * 40
    size_of_headers = _align_up(headers_raw_end, 0x200)
    size_of_image = (1 + len(all_sections)) * 0x1000

    buf = bytearray(size_of_headers)

    # DOS header
    struct.pack_into("<2s", buf, 0, b"MZ")
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF file header
    struct.pack_into("<4s", buf, e_lfanew, b"PE\x00\x00")
    machine = 0x8664 if is_pe64 else 0x014C
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        len(all_sections),
        0x67500000,  # TimeDateStamp
        0,
        0,
        size_of_optional_header,
        0x0002,  # IMAGE_FILE_EXECUTABLE_IMAGE
    )

    opt_offset = e_lfanew + 24
    magic = (
        optional_magic_override
        if optional_magic_override is not None
        else (0x20B if is_pe64 else 0x10B)
    )

    if is_pe64:
        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            buf,
            opt_offset,
            magic,
            14,
            0,
            0,
            0,
            0,
            0x1000,  # AddressOfEntryPoint
            0x1000,  # BaseOfCode
            0x0000000140000000,  # ImageBase
            0x1000,  # SectionAlignment
            0x200,  # FileAlignment
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            size_of_headers,
            0,
            3,  # IMAGE_SUBSYSTEM_WINDOWS_CUI
            0,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        data_dir_offset = opt_offset + 112
    else:
        struct.pack_into(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            buf,
            opt_offset,
            magic,
            14,
            0,
            0,
            0,
            0,
            0x1000,  # AddressOfEntryPoint
            0x1000,  # BaseOfCode
            0x2000,  # BaseOfData
            0x00400000,  # ImageBase
            0x1000,  # SectionAlignment
            0x200,  # FileAlignment
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            size_of_headers,
            0,
            3,  # IMAGE_SUBSYSTEM_WINDOWS_CUI
            0,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        data_dir_offset = opt_offset + 96

    if import_rva:
        # DataDirectory[1] = IMAGE_DIRECTORY_ENTRY_IMPORT
        struct.pack_into("<II", buf, data_dir_offset + 8, import_rva, import_size)

    section_table_offset = opt_offset + size_of_optional_header
    raw_cursor = size_of_headers
    payload = bytearray()

    for idx, sec in enumerate(all_sections):
        sec_rva = (idx + 1) * 0x1000
        raw_size = len(sec.data)
        raw_offset = raw_cursor if raw_size > 0 else 0
        virt_size = sec.virtual_size if sec.virtual_size is not None else raw_size

        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            section_table_offset + idx * 40,
            sec.name.encode("ascii")[:8].ljust(8, b"\x00"),
            virt_size,
            sec_rva,
            raw_size,
            raw_offset,
            0,
            0,
            0,
            0,
            sec.characteristics,
        )
        if raw_size > 0:
            payload.extend(sec.data)
            raw_cursor += raw_size

    buf.extend(payload)
    return bytes(buf)
