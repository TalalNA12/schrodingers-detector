"""Integration tests for analysis submission, upload security, image, and JSON reporting."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.database.connection import (
    create_db_engine,
    create_session_factory,
    init_db,
)
from backend.main import create_app
from backend.modules.pe_extractor import FEATURE_NAMES
from backend.modules.pipeline import run_analysis_pipeline
from tests.pe_fixtures import (
    IMAGE_SCN_MEM_READ,
    SyntheticSection,
    build_synthetic_pe,
)


def test_upload_valid_pe_returns_201_with_actual_evidence_and_persists(
    client: TestClient, temp_db_path: Path
) -> None:
    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        imports_by_dll=[("KERNEL32.dll", ["CreateFileW", "ExitProcess"])],
    )
    expected_sha = hashlib.sha256(pe_bytes).hexdigest()

    response = client.post(
        "/api/v1/analyses",
        files={"file": ("../../evil_path/fixture.exe", pe_bytes, "application/octet-stream")},
    )
    assert response.status_code == 201
    body = response.json()

    assert body["status"] == "complete"
    assert body["duplicate"] is False
    assert body["image_available"] is True
    assert body["sample"]["sha256"] == expected_sha
    assert body["sample"]["filename"] == "fixture.exe"
    assert body["sample"]["file_size"] == len(pe_bytes)
    assert body["sample"]["architecture"] == "PE32"
    assert body["feature_schema_version"] == "pe-v1"
    assert tuple(body["feature_vector"].keys()) == FEATURE_NAMES
    assert body["prediction"] == {
        "status": "not_evaluated",
        "verdict": None,
        "ransomware_score": None,
        "model_version": None,
    }
    assert body["notes"] == []
    assert body["limitations"] == ["Static analysis only; file safety is not established."]

    # Verify persistence in a fresh engine/session after reopening the SQLite file.
    engine = create_db_engine(temp_db_path)
    try:
        with create_session_factory(engine)() as fresh_session:
            from backend.database import crud

            persisted = crud.get_analysis_by_id(fresh_session, body["id"])
            assert persisted is not None
            assert persisted.sample.sha256 == expected_sha
            assert persisted.image_png is not None
            assert persisted.image_png.startswith(b"\x89PNG\r\n\x1a\n")
    finally:
        engine.dispose()


def test_duplicate_submission_reuses_sample_and_creates_distinct_analysis(
    client: TestClient,
) -> None:
    pe_bytes = build_synthetic_pe(is_pe64=True)

    first = client.post(
        "/api/v1/analyses",
        files={"file": ("first.exe", pe_bytes, "application/octet-stream")},
    )
    second = client.post(
        "/api/v1/analyses",
        files={"file": ("second.exe", pe_bytes, "application/octet-stream")},
    )

    assert first.status_code == 201
    assert second.status_code == 201
    first_json = first.json()
    second_json = second.json()

    assert first_json["id"] != second_json["id"]
    assert first_json["sample"]["id"] == second_json["sample"]["id"]
    assert first_json["duplicate"] is False
    assert second_json["duplicate"] is True
    assert second_json["sample"]["filename"] == "second.exe"


def test_invalid_and_empty_uploads_rejected_without_persisting_records(
    client: TestClient,
) -> None:
    empty_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("empty.exe", b"", "application/octet-stream")},
    )
    assert empty_resp.status_code == 422
    assert empty_resp.json()["detail"]["code"] == "EMPTY_FILE"

    bad_pe_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("not_pe.txt", b"plain text payload" * 10, "text/plain")},
    )
    assert bad_pe_resp.status_code == 422
    assert bad_pe_resp.json()["detail"]["code"] == "INVALID_PE"
    assert "Traceback" not in bad_pe_resp.text

    history = client.get("/api/v1/analyses")
    assert history.status_code == 200
    assert history.json()["total"] == 0


def test_extraction_failure_leaves_zero_partial_database_records(
    client: TestClient,
) -> None:
    pe_bytes = bytearray(build_synthetic_pe(is_pe64=False))
    # Corrupt normal import directory RVA so ingestion passes (fast_load) but
    # pe_extractor rejects malformed import directory.
    struct.pack_into("<II", pe_bytes, 0x80 + 24 + 96 + 8, 0x7FFF0000, 40)

    resp = client.post(
        "/api/v1/analyses",
        files={"file": ("bad_imports.exe", bytes(pe_bytes), "application/octet-stream")},
    )
    assert resp.status_code == 422
    assert resp.json()["detail"]["code"] == "MALFORMED_PE"

    history = client.get("/api/v1/analyses")
    assert history.status_code == 200
    assert history.json()["total"] == 0


def test_oversized_upload_and_streaming_body_limit_without_content_length(
    tmp_path: Path,
) -> None:
    # Configure a small upload limit (2048 bytes) for deterministic boundary testing.
    pe_bytes = build_synthetic_pe(
        sections=[
            SyntheticSection(
                name=".text",
                data=b"\x90" * 4096,
                characteristics=IMAGE_SCN_MEM_READ,
                virtual_size=4096,
            )
        ]
    )
    settings = Settings(
        database_path=tmp_path / "limit_test.sqlite3",
        model_path=tmp_path / "missing_model.txt",
        max_upload_bytes=2048,
    )
    app = create_app(settings=settings)

    with TestClient(app) as limited_client:
        # 1. Normal multipart upload exceeding max_upload_bytes -> 413
        resp = limited_client.post(
            "/api/v1/analyses",
            files={"file": ("large.exe", pe_bytes, "application/octet-stream")},
        )
        assert resp.status_code == 413
        assert resp.json()["detail"]["code"] == "PAYLOAD_TOO_LARGE"

        # 2. Chunked / un-lengthed stream exceeding max_body_bytes (2048 + 64 KiB)
        # without Content-Length header must still be rejected by BoundedUploadMiddleware.
        oversized_stream = iter([b"x" * 32768, b"y" * 32768, b"z" * 32768])
        stream_resp = limited_client.post(
            "/api/v1/analyses",
            content=oversized_stream,
            headers={"Content-Type": "multipart/form-data; boundary=----testboundary"},
        )
        assert stream_resp.status_code == 413
        assert stream_resp.json()["detail"]["code"] == "PAYLOAD_TOO_LARGE"


def test_malformed_multipart_missing_file_or_extra_field_rejected(
    client: TestClient,
) -> None:
    pe_bytes = build_synthetic_pe()

    missing_file = client.post("/api/v1/analyses", data={"other": "value"})
    assert missing_file.status_code == 422

    extra_field = client.post(
        "/api/v1/analyses",
        files={"file": ("ok.exe", pe_bytes, "application/octet-stream")},
        data={"extra": "unexpected"},
    )
    assert extra_field.status_code == 422


def test_unavailable_image_returns_404_and_json_report_excludes_raw_and_image_bytes(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("backend.modules.pipeline.resolve_image_converter", lambda: None)

    pe_bytes = build_synthetic_pe(
        imports_by_dll=[("KERNEL32.dll", ["CreateFileA"])],
    )
    create_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("../unsafe/report_test.exe", pe_bytes, "application/octet-stream")},
    )
    assert create_resp.status_code == 201
    analysis_id = create_resp.json()["id"]
    sha256 = create_resp.json()["sample"]["sha256"]

    img_resp = client.get(f"/api/v1/analyses/{analysis_id}/image")
    assert img_resp.status_code == 404
    assert img_resp.json()["detail"]["code"] == "IMAGE_UNAVAILABLE"

    report_resp = client.get(f"/api/v1/analyses/{analysis_id}/report")
    assert report_resp.status_code == 200
    assert report_resp.headers["content-type"].startswith("application/json")
    disposition = report_resp.headers["content-disposition"]
    assert f"analysis-{analysis_id}-{sha256[:12]}.json" in disposition

    report_data = json.loads(report_resp.content)
    assert report_data["id"] == analysis_id
    assert report_data["sample"]["sha256"] == sha256
    assert report_data["prediction"]["status"] == "not_evaluated"
    assert "image_png" not in report_data
    assert "raw_bytes" not in report_data


def _make_valid_grayscale_png() -> bytes:
    import io

    from PIL import Image

    buf = io.BytesIO()
    Image.new("L", (128, 128), color=64).save(buf, format="PNG")
    return buf.getvalue()


def test_available_image_fixture_integration_serves_png_and_excludes_from_report(
    tmp_path: Path,
) -> None:
    """Test image endpoint using a genuine 128x128 grayscale PNG generated with Pillow."""
    db_path = tmp_path / "with_image.sqlite3"
    engine = create_db_engine(db_path)
    init_db(engine)
    synthetic_png = _make_valid_grayscale_png()

    try:
        with create_session_factory(engine)() as session:
            result = run_analysis_pipeline(
                session,
                raw_bytes=build_synthetic_pe(),
                filename="fixture.exe",
                image_converter=lambda _raw: synthetic_png,
            )
            assert result.image_available is True
            analysis_id = result.id
    finally:
        engine.dispose()

    settings = Settings(database_path=db_path, model_path=tmp_path / "missing.txt")
    with TestClient(create_app(settings=settings)) as app_client:
        img_resp = app_client.get(f"/api/v1/analyses/{analysis_id}/image")
        assert img_resp.status_code == 200
        assert img_resp.headers["content-type"] == "image/png"
        assert img_resp.content == synthetic_png

        report_resp = app_client.get(f"/api/v1/analyses/{analysis_id}/report")
        assert report_resp.status_code == 200
        report_json = report_resp.json()
        assert report_json["image_available"] is True
        assert "image_png" not in report_json


def test_derived_png_validation_rejects_invalid_outputs_without_persisting(
    tmp_path: Path,
) -> None:
    import io

    from PIL import Image
    from sqlalchemy import select

    from backend.database.models import Analysis, Sample
    from backend.modules.pipeline import MAX_DERIVED_IMAGE_BYTES, ImageGenerationError

    valid_png = _make_valid_grayscale_png()
    wrong_size_buf = io.BytesIO()
    Image.new("L", (64, 64), color=10).save(wrong_size_buf, format="PNG")
    wrong_mode_buf = io.BytesIO()
    Image.new("RGB", (128, 128), color=(1, 2, 3)).save(wrong_mode_buf, format="PNG")

    bad_outputs: list[object] = [
        valid_png[:24],  # truncated PNG
        b"not an image at all",
        wrong_size_buf.getvalue(),
        wrong_mode_buf.getvalue(),
        valid_png + b"\x00" * (MAX_DERIVED_IMAGE_BYTES + 1),
    ]

    db_path = tmp_path / "bad_png.sqlite3"
    engine = create_db_engine(db_path)
    init_db(engine)
    pe_bytes = build_synthetic_pe()

    try:
        with create_session_factory(engine)() as session:
            for bad in bad_outputs:
                with pytest.raises(ImageGenerationError):
                    run_analysis_pipeline(
                        session,
                        raw_bytes=pe_bytes,
                        filename="bad_img.exe",
                        image_converter=lambda _raw, out=bad: out,  # type: ignore[arg-type]
                    )

            with pytest.raises(ImageGenerationError):
                run_analysis_pipeline(
                    session,
                    raw_bytes=pe_bytes,
                    filename="boom.exe",
                    image_converter=lambda _raw: (_ for _ in ()).throw(RuntimeError("fail")),
                )

            assert session.scalars(select(Sample)).all() == []
            assert session.scalars(select(Analysis)).all() == []
    finally:
        engine.dispose()


def test_resolve_image_converter_distinguishes_absent_broken_and_incompatible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib
    import importlib.util
    import types

    from backend.modules.pipeline import ImageGenerationError, resolve_image_converter

    # 1. Absent module -> None
    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: None)
    assert resolve_image_converter() is None

    # 2. Present module whose import fails due to missing dependency -> ImageGenerationError
    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: object())

    def _broken_import(_name: str) -> object:
        raise ModuleNotFoundError("missing_dep")

    monkeypatch.setattr(importlib, "import_module", _broken_import)
    with pytest.raises(ImageGenerationError):
        resolve_image_converter()

    # 3. Present module without compatible callable -> ImageGenerationError
    monkeypatch.setattr(importlib, "import_module", lambda _name: types.SimpleNamespace())
    with pytest.raises(ImageGenerationError):
        resolve_image_converter()

    # 4. Present module with compatible callable -> returns callable
    def _dummy_conv(raw: bytes) -> bytes:
        return raw

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda _name: types.SimpleNamespace(convert_to_grayscale_png=_dummy_conv),
    )
    assert resolve_image_converter() is _dummy_conv


def test_upload_file_closed_on_success_and_failure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.datastructures import UploadFile

    opened_files: list[object] = []
    orig_init = UploadFile.__init__

    def tracked_init(self: UploadFile, *args: object, **kwargs: object) -> None:
        orig_init(self, *args, **kwargs)
        opened_files.append(self.file)

    monkeypatch.setattr(UploadFile, "__init__", tracked_init)

    # 1. Success path
    ok_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("ok.exe", build_synthetic_pe(), "application/octet-stream")},
    )
    assert ok_resp.status_code == 201

    # 2. Failure path (invalid PE)
    fail_resp = client.post(
        "/api/v1/analyses",
        files={"file": ("bad.exe", b"not a pe" * 10, "application/octet-stream")},
    )
    assert fail_resp.status_code == 422

    # 3. Failure path (multiple file fields)
    multi_resp = client.post(
        "/api/v1/analyses",
        files=[
            ("file", ("a.exe", build_synthetic_pe(), "application/octet-stream")),
            ("file", ("b.exe", build_synthetic_pe(), "application/octet-stream")),
        ],
    )
    assert multi_resp.status_code == 422

    assert len(opened_files) >= 3
    assert all(f.closed for f in opened_files)  # type: ignore[attr-defined]


def test_direct_asgi_streaming_limits_and_temp_file_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    import starlette.formparsers
    from starlette.datastructures import UploadFile

    # Force SpooledTemporaryFile to spill/open on small payloads for test observability.
    monkeypatch.setattr(starlette.formparsers.MultiPartParser, "spool_max_size", 128)

    opened_files: list[object] = []
    orig_init = UploadFile.__init__

    def tracked_init(self: UploadFile, *args: object, **kwargs: object) -> None:
        orig_init(self, *args, **kwargs)
        opened_files.append(self.file)

    monkeypatch.setattr(UploadFile, "__init__", tracked_init)

    pe_bytes = build_synthetic_pe()
    settings = Settings(
        database_path=tmp_path / "asgi_limits.sqlite3",
        model_path=tmp_path / "missing.txt",
        max_upload_bytes=len(pe_bytes),
    )
    app = create_app(settings=settings)

    def _build_multipart(payload: bytes, boundary: str = "----testbound") -> bytes:
        return (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="sample.exe"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("ascii") + payload + f"\r\n--{boundary}--\r\n".encode("ascii")

    async def _call_asgi(
        chunks: list[dict[str, object]],
        headers: list[tuple[bytes, bytes]],
    ) -> tuple[int, bytes]:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/api/v1/analyses",
            "raw_path": b"/api/v1/analyses",
            "query_string": b"",
            "headers": headers,
        }
        idx = 0
        status_code = 0
        resp_body = bytearray()

        async def receive() -> dict[str, object]:
            nonlocal idx
            if idx < len(chunks):
                msg = chunks[idx]
                idx += 1
                return msg
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict[str, object]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])  # type: ignore[arg-type]
            elif message["type"] == "http.response.body":
                resp_body.extend(message.get("body", b""))  # type: ignore[arg-type]

        async with app.router.lifespan_context(app):
            await app(scope, receive, send)
        return status_code, bytes(resp_body)

    boundary = "----testbound"
    ct_header = (b"content-type", f"multipart/form-data; boundary={boundary}".encode("ascii"))

    # 1. Exact executable size boundary without Content-Length -> 201
    exact_body = _build_multipart(pe_bytes, boundary)
    mid = len(exact_body) // 2
    code, _ = asyncio.run(
        _call_asgi(
            [
                {"type": "http.request", "body": exact_body[:mid], "more_body": True},
                {"type": "http.request", "body": exact_body[mid:], "more_body": False},
            ],
            [ct_header],
        )
    )
    assert code == 201

    # 2. Oversized multipart arriving in multiple chunks without Content-Length,
    # exceeding limit AFTER SpooledTemporaryFile creation -> single 413 & file closed.
    opened_files.clear()
    oversized_body = _build_multipart(b"A" * (len(pe_bytes) + 70_000), boundary)
    chunk_1 = oversized_body[:512]
    chunk_2 = oversized_body[512:]
    code2, body2 = asyncio.run(
        _call_asgi(
            [
                {"type": "http.request", "body": chunk_1, "more_body": True},
                {"type": "http.request", "body": chunk_2, "more_body": False},
            ],
            [ct_header],
        )
    )
    assert code2 == 413
    assert json.loads(body2)["detail"]["code"] == "PAYLOAD_TOO_LARGE"
    assert len(opened_files) >= 1
    assert all(f.closed for f in opened_files)  # type: ignore[attr-defined]

    # 3. Lying small Content-Length with oversized actual body -> 413
    code3, _ = asyncio.run(
        _call_asgi(
            [
                {"type": "http.request", "body": chunk_1, "more_body": True},
                {"type": "http.request", "body": chunk_2, "more_body": False},
            ],
            [ct_header, (b"content-length", b"100")],
        )
    )
    assert code3 == 413

    # 4. Client disconnection after temp file creation -> temp file closed cleanly.
    opened_files.clear()
    code4, _ = asyncio.run(
        _call_asgi(
            [
                {"type": "http.request", "body": chunk_1, "more_body": True},
                {"type": "http.disconnect"},
            ],
            [ct_header],
        )
    )
    assert code4 == 499
    assert len(opened_files) >= 1
    assert all(f.closed for f in opened_files)  # type: ignore[attr-defined]


def test_openapi_spec_documents_multipart_file_upload(client: TestClient) -> None:
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    post_spec = resp.json()["paths"]["/api/v1/analyses"]["post"]
    file_schema = post_spec["requestBody"]["content"]["multipart/form-data"]["schema"][
        "properties"
    ]["file"]
    assert file_schema["type"] == "string"
    assert file_schema["format"] == "binary"
