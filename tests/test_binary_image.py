"""Unit and integration tests for deterministic binary-to-grayscale conversion."""

from __future__ import annotations

import io
from typing import Any

import numpy as np
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from backend.modules.binary_image import (
    IMAGE_WIDTH,
    MAX_INPUT_BYTES,
    OUTPUT_MODE,
    OUTPUT_SIZE,
    bytes_to_grayscale_array,
    convert_to_grayscale_png,
)
from backend.modules.pipeline import (
    MAX_DERIVED_IMAGE_BYTES,
    resolve_image_converter,
    validate_derived_png,
)
from tests.pe_fixtures import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    SyntheticSection,
    build_synthetic_pe,
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


@pytest.mark.parametrize("is_pe64", [False, True])
def test_convert_synthetic_pe_returns_valid_128x128_grayscale_png(is_pe64: bool) -> None:
    pe_bytes = build_synthetic_pe(
        is_pe64=is_pe64,
        sections=[
            SyntheticSection(
                name=".text",
                data=bytes(range(256)) * 4,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            )
        ],
    )
    png_bytes = convert_to_grayscale_png(pe_bytes)

    assert png_bytes.startswith(_PNG_SIGNATURE)
    assert len(png_bytes) <= MAX_DERIVED_IMAGE_BYTES
    assert validate_derived_png(png_bytes) == png_bytes

    with Image.open(io.BytesIO(png_bytes)) as img:
        assert img.format == "PNG"
        assert img.mode == OUTPUT_MODE
        assert img.size == OUTPUT_SIZE


def test_conversion_is_deterministic_and_input_sensitive() -> None:
    pe_a = build_synthetic_pe(is_pe64=False)
    pe_b = build_synthetic_pe(
        is_pe64=False,
        sections=[
            SyntheticSection(
                name=".text",
                data=b"\xab\xcd" * 256,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            )
        ],
    )

    png_a1 = convert_to_grayscale_png(pe_a)
    png_a2 = convert_to_grayscale_png(pe_a)
    png_b = convert_to_grayscale_png(pe_b)

    assert png_a1 == png_a2
    assert png_a1 != png_b


@pytest.mark.parametrize("length", [1, 255, 256, 257])
def test_row_major_arrangement_and_last_row_zero_padding(length: int) -> None:
    raw = bytes((i % 251) + 1 for i in range(length))
    grid = bytes_to_grayscale_array(raw)

    expected_rows = 1 if length <= IMAGE_WIDTH else 2
    assert grid.dtype == np.uint8
    assert grid.shape == (expected_rows, IMAGE_WIDTH)

    flat_expected = np.zeros(expected_rows * IMAGE_WIDTH, dtype=np.uint8)
    flat_expected[:length] = np.frombuffer(raw, dtype=np.uint8)
    np.testing.assert_array_equal(grid.ravel(), flat_expected)

    png_bytes = convert_to_grayscale_png(raw)
    assert validate_derived_png(png_bytes) == png_bytes


def test_bytearray_input_matches_bytes_output() -> None:
    pe_bytes = build_synthetic_pe(is_pe64=True)
    assert convert_to_grayscale_png(bytearray(pe_bytes)) == convert_to_grayscale_png(pe_bytes)


@pytest.mark.parametrize("bad_input", [None, "not bytes", 123, [1, 2, 3]])
def test_invalid_input_type_raises_type_error(bad_input: Any) -> None:
    with pytest.raises(TypeError):
        convert_to_grayscale_png(bad_input)


def test_invalid_values_and_bounds_raise_value_error() -> None:
    with pytest.raises(ValueError, match="empty"):
        convert_to_grayscale_png(b"")

    with pytest.raises(ValueError, match="exceeds maximum"):
        convert_to_grayscale_png(b"\x00" * 17, max_input_bytes=16)

    with pytest.raises(ValueError, match="exceeds maximum"):
        bytes_to_grayscale_array(b"\x00" * (MAX_INPUT_BYTES + 1))

    with pytest.raises(ValueError, match="width"):
        convert_to_grayscale_png(b"\x01\x02", width=0)

    with pytest.raises(ValueError, match="width"):
        bytes_to_grayscale_array(b"\x01\x02", width=True)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="max_input_bytes"):
        bytes_to_grayscale_array(b"\x01\x02", max_input_bytes=True)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="output_size"):
        convert_to_grayscale_png(b"\x01\x02", output_size=(0, 128))

    with pytest.raises(ValueError, match="output_size"):
        convert_to_grayscale_png(b"\x01\x02", output_size=(True, 128))  # type: ignore[arg-type]


def test_pipeline_and_api_integration_generates_and_serves_png(client: TestClient) -> None:
    assert resolve_image_converter() is convert_to_grayscale_png

    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        imports_by_dll=[("KERNEL32.dll", ["CreateFileW", "ExitProcess"])],
    )
    expected_png = convert_to_grayscale_png(pe_bytes)

    post_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("visual_fixture.exe", pe_bytes, "application/octet-stream")},
    )
    assert post_resp.status_code == 201
    analysis_json = post_resp.json()
    assert analysis_json["image_available"] is True
    analysis_id = analysis_json["id"]

    img_resp = client.get(f"/api/v1/analyses/{analysis_id}/image")
    assert img_resp.status_code == 200
    assert img_resp.headers["content-type"] == "image/png"
    assert img_resp.content == expected_png

    report_resp = client.get(f"/api/v1/analyses/{analysis_id}/report")
    assert report_resp.status_code == 200
    report_json = report_resp.json()
    assert report_json["image_available"] is True
    assert "image_png" not in report_json
    assert "raw_bytes" not in report_json
