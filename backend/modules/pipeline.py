"""Analysis pipeline orchestration for static PE ingestion, extraction, and persistence."""

from __future__ import annotations

import importlib
import importlib.util
import io
import time
from collections.abc import Callable
from typing import cast

from PIL import Image, UnidentifiedImageError
from sqlalchemy.orm import Session

from backend.database import crud
from backend.modules.ingestion import ingest_bytes
from backend.modules.pe_extractor import extract_pe_features
from backend.schemas import AnalysisDetailResponse, build_analysis_detail_response

ImageConverter = Callable[[bytes], bytes]

DERIVED_IMAGE_SIZE = (128, 128)
DERIVED_IMAGE_MODE = "L"
MAX_DERIVED_IMAGE_BYTES = 1024 * 1024  # 1 MiB upper bound for a 128x128 grayscale PNG
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class ImageGenerationError(Exception):
    """Raised when an available binary-image module fails or returns invalid output."""

    def __init__(self, message: str = "Derived binary image generation failed.") -> None:
        super().__init__(message)
        self.code = "IMAGE_GENERATION_FAILED"
        self.message = message


def resolve_image_converter() -> ImageConverter | None:
    """Resolve Tayyeba's optional binary_image converter if the module exists locally.

    Returns ``None`` only when ``backend.modules.binary_image`` itself is absent.
    Raises ``ImageGenerationError`` if the module exists but fails to import or
    does not expose a compatible callable.
    """
    if importlib.util.find_spec("backend.modules.binary_image") is None:
        return None

    try:
        module = importlib.import_module("backend.modules.binary_image")
    except Exception as exc:
        raise ImageGenerationError(
            "Derived binary image module exists but failed to import."
        ) from exc

    for attr in ("convert_to_grayscale_png", "binary_to_png", "generate_grayscale_png"):
        fn = getattr(module, attr, None)
        if callable(fn):
            return cast(ImageConverter, fn)

    raise ImageGenerationError(
        "Derived binary image module does not expose a compatible converter callable."
    )


def validate_derived_png(image_bytes: bytes) -> bytes:
    """Validate that derived image bytes represent a valid 128x128 grayscale PNG."""
    if not isinstance(image_bytes, bytes) or not image_bytes:
        raise ImageGenerationError("Derived binary image output must be non-empty bytes.")
    if len(image_bytes) > MAX_DERIVED_IMAGE_BYTES:
        raise ImageGenerationError(
            f"Derived binary image exceeds maximum size of {MAX_DERIVED_IMAGE_BYTES} bytes."
        )
    if not image_bytes.startswith(_PNG_SIGNATURE):
        raise ImageGenerationError("Derived binary image is not a valid PNG signature.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as verify_img:
            verify_img.verify()

        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.format != "PNG":
                raise ImageGenerationError("Derived binary image format must be PNG.")
            if img.size != DERIVED_IMAGE_SIZE:
                raise ImageGenerationError(
                    f"Derived binary image dimensions must be {DERIVED_IMAGE_SIZE}, "
                    f"got {img.size}."
                )
            if img.mode != DERIVED_IMAGE_MODE:
                raise ImageGenerationError(
                    f"Derived binary image mode must be grayscale ('{DERIVED_IMAGE_MODE}'), "
                    f"got '{img.mode}'."
                )
            img.load()
    except ImageGenerationError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ImageGenerationError("Derived binary image failed PNG decoding verification.") from exc

    return image_bytes


def run_analysis_pipeline(
    session: Session,
    *,
    raw_bytes: bytes | bytearray,
    filename: str | None = None,
    max_upload_bytes: int | None = None,
    image_converter: ImageConverter | None = None,
) -> AnalysisDetailResponse:
    """Execute bounded ingestion, PE extraction, optional imaging, and atomic persistence."""
    started = time.perf_counter()

    ingested = ingest_bytes(
        raw_bytes,
        filename=filename,
        max_upload_bytes=max_upload_bytes,
    )
    extracted = extract_pe_features(ingested.raw_bytes)

    converter = image_converter if image_converter is not None else resolve_image_converter()
    image_png: bytes | None = None
    if converter is not None:
        try:
            generated = converter(ingested.raw_bytes)
        except Exception as exc:
            raise ImageGenerationError("Derived binary image generation failed.") from exc
        image_png = validate_derived_png(generated)

    duration_ms = round((time.perf_counter() - started) * 1000.0, 3)

    try:
        sample, created_sample = crud.get_or_create_sample(
            session,
            sha256=ingested.sha256,
            file_size=ingested.file_size,
            architecture=ingested.architecture,
        )
        duplicate = not created_sample

        analysis = crud.create_analysis(
            session,
            sample_id=sample.id,
            filename=ingested.filename,
            headers=extracted.headers,
            sections=extracted.sections,
            imports=extracted.imports,
            feature_vector=extracted.feature_vector,
            feature_schema_version=extracted.feature_schema_version,
            image_png=image_png,
            duration_ms=duration_ms,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise

    persisted = crud.get_analysis_by_id(session, analysis.id)
    if persisted is None:
        raise RuntimeError("Persisted analysis could not be reloaded after commit.")

    return build_analysis_detail_response(persisted, duplicate=duplicate)
