"""Deterministic binary-to-grayscale PNG visualization for static PE inspection."""

from __future__ import annotations

import io
import math

import numpy as np
from PIL import Image

from backend.config import DEFAULT_MAX_UPLOAD_BYTES

IMAGE_WIDTH: int = 256
OUTPUT_SIZE: tuple[int, int] = (128, 128)
OUTPUT_MODE: str = "L"
MAX_INPUT_BYTES: int = DEFAULT_MAX_UPLOAD_BYTES


def bytes_to_grayscale_array(
    raw_bytes: bytes | bytearray,
    *,
    width: int = IMAGE_WIDTH,
    max_input_bytes: int = MAX_INPUT_BYTES,
) -> np.ndarray:
    """Arrange raw executable bytes row-major into a zero-padded 2D uint8 array."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise TypeError("raw_bytes must be bytes or bytearray.")
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        raise ValueError("width must be a positive integer.")
    if isinstance(max_input_bytes, bool) or not isinstance(max_input_bytes, int) or max_input_bytes <= 0:
        raise ValueError("max_input_bytes must be a positive integer.")

    total_bytes = len(raw_bytes)
    if total_bytes == 0:
        raise ValueError("raw_bytes must not be empty.")
    if total_bytes > max_input_bytes:
        raise ValueError(
            f"raw_bytes length {total_bytes} exceeds maximum allowed {max_input_bytes} bytes."
        )

    rows = math.ceil(total_bytes / width)
    padded_size = rows * width
    flat = np.frombuffer(raw_bytes, dtype=np.uint8)
    if padded_size > total_bytes:
        grid = np.zeros(padded_size, dtype=np.uint8)
        grid[:total_bytes] = flat
    else:
        grid = flat.copy()
    return grid.reshape((rows, width))


def convert_to_grayscale_png(
    raw_bytes: bytes | bytearray,
    *,
    width: int = IMAGE_WIDTH,
    output_size: tuple[int, int] = OUTPUT_SIZE,
    max_input_bytes: int = MAX_INPUT_BYTES,
) -> bytes:
    """Convert raw bytes into a deterministic 128x128 8-bit grayscale PNG."""
    if (
        not isinstance(output_size, tuple)
        or len(output_size) != 2
        or any(
            not isinstance(dim, int) or isinstance(dim, bool) or dim <= 0
            for dim in output_size
        )
    ):
        raise ValueError("output_size must be a 2-tuple of positive integers.")

    grid = bytes_to_grayscale_array(
        raw_bytes,
        width=width,
        max_input_bytes=max_input_bytes,
    )

    image = Image.fromarray(grid)
    if image.mode != OUTPUT_MODE:
        image = image.convert(OUTPUT_MODE)

    resized = image.resize(output_size, resample=Image.Resampling.BILINEAR)

    buf = io.BytesIO()
    resized.save(buf, format="PNG", optimize=False)
    return buf.getvalue()
