"""Focused security hardening regression tests (SEC-05..SEC-15)."""

from __future__ import annotations

import asyncio
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Self

import anyio.to_thread
import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.modules._pe_validation import MAX_CUMULATIVE_SECTION_BYTES
from backend.modules.classifier import (
    MAX_METADATA_FILE_BYTES,
    MAX_MODEL_ARTIFACT_BYTES,
    ModelIntegrityError,
    _read_bounded_bytes,
)
from backend.modules.ingestion import MalformedPEError, ingest_bytes
from backend.modules.pe_extractor import PEExtractionError, extract_pe_features
from tests.pe_fixtures import IMAGE_SCN_MEM_READ, SyntheticSection, build_synthetic_pe


def test_overlapping_sections_within_budget_succeed_and_excessive_budget_rejected() -> None:
    pe_ok = bytearray(
        build_synthetic_pe(
            sections=[
                SyntheticSection(
                    name=".s1",
                    data=b"\xab" * 512,
                    characteristics=IMAGE_SCN_MEM_READ,
                ),
                SyntheticSection(
                    name=".s2",
                    data=b"\xcd" * 512,
                    characteristics=IMAGE_SCN_MEM_READ,
                ),
            ]
        )
    )
    sec_table_offset = 0x80 + 24 + 224
    s1_raw_size, s1_raw_off = struct.unpack_from("<II", pe_ok, sec_table_offset + 16)
    struct.pack_into("<II", pe_ok, sec_table_offset + 40 + 16, s1_raw_size, s1_raw_off)

    ingested = ingest_bytes(bytes(pe_ok), "overlap_ok.exe")
    extracted = extract_pe_features(ingested.raw_bytes)
    assert extracted.sections[0]["entropy"] == extracted.sections[1]["entropy"]

    chunk_size = 180 * 1024
    pe_heavy = bytearray(
        build_synthetic_pe(
            sections=[
                SyntheticSection(
                    name=f".o{i}",
                    data=b"" if i > 0 else (b"\x55" * chunk_size),
                    characteristics=IMAGE_SCN_MEM_READ,
                    virtual_size=chunk_size,
                )
                for i in range(200)
            ]
        )
    )
    heavy_sec_table = 0x80 + 24 + 224
    s0_size, s0_off = struct.unpack_from("<II", pe_heavy, heavy_sec_table + 16)
    assert s0_size == chunk_size
    assert 200 * s0_size > MAX_CUMULATIVE_SECTION_BYTES
    for idx in range(1, 200):
        struct.pack_into(
            "<II", pe_heavy, heavy_sec_table + idx * 40 + 16, s0_size, s0_off
        )

    with pytest.raises(MalformedPEError, match="budget"):
        ingest_bytes(bytes(pe_heavy), "budget_exceeded.exe")

    with pytest.raises(PEExtractionError, match="budget"):
        extract_pe_features(bytes(pe_heavy))


def test_declared_import_directory_exceeding_image_or_size_limit_rejected() -> None:
    pe_bytes = bytearray(build_synthetic_pe(is_pe64=False))
    import_dir_offset = 0x80 + 24 + 96 + 8
    struct.pack_into("<II", pe_bytes, import_dir_offset, 0x1000, 0x100000)

    with pytest.raises(PEExtractionError) as exc_info:
        extract_pe_features(bytes(pe_bytes))
    assert exc_info.value.code == "MALFORMED_PE"


def test_same_lifespan_concurrency_saturation_failures_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.datastructures import FormData

    from backend.api import analysis as analysis_api

    settings = Settings(
        database_path=tmp_path / "concurrency_same_lifespan.sqlite3",
        model_path=tmp_path / "missing.txt",
        max_concurrent_analyses=1,
    )
    app = create_app(settings=settings)
    pe_bytes = build_synthetic_pe()

    entered_worker = threading.Event()
    release_worker = threading.Event()
    orig_worker = analysis_api._run_pipeline_in_worker

    def _gated_worker(session_factory: object, **kwargs: object) -> object:
        entered_worker.set()
        assert release_worker.wait(timeout=5.0)
        return orig_worker(session_factory, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(analysis_api, "_run_pipeline_in_worker", _gated_worker)

    # All requests run inside ONE TestClient lifespan so the exact same semaphore is exercised.
    with (
        TestClient(app, raise_server_exceptions=False) as client,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        # 1. Saturate slot 1 and confirm 2nd concurrent request gets 503 while reads stay 200.
        future_1 = pool.submit(
            client.post,
            "/api/v1/analyses",
            files={"file": ("first.exe", pe_bytes, "application/octet-stream")},
        )
        assert entered_worker.wait(timeout=5.0)

        saturated = client.post(
            "/api/v1/analyses",
            files={"file": ("second.exe", pe_bytes, "application/octet-stream")},
        )
        assert saturated.status_code == 503
        assert saturated.json()["detail"]["code"] == "ANALYSIS_CAPACITY_EXHAUSTED"
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/analyses").status_code == 200

        release_worker.set()
        assert future_1.result(timeout=5.0).status_code == 201

        # Restore normal worker for failure-recovery checks within the same lifespan.
        monkeypatch.setattr(analysis_api, "_run_pipeline_in_worker", orig_worker)

        # 2. Invalid multipart (missing file) -> 422, slot recovered.
        assert client.post("/api/v1/analyses", data={"wrong": "1"}).status_code == 422

        # 3. Invalid PE -> 422, slot recovered.
        assert (
            client.post(
                "/api/v1/analyses",
                files={"file": ("bad.exe", b"not a pe" * 10, "application/octet-stream")},
            ).status_code
            == 422
        )

        # 4. Unexpected worker failure -> 500, slot recovered.
        def _exploding_worker(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError("simulated unexpected worker crash")

        monkeypatch.setattr(analysis_api, "_run_pipeline_in_worker", _exploding_worker)
        assert (
            client.post(
                "/api/v1/analyses",
                files={"file": ("boom.exe", pe_bytes, "application/octet-stream")},
            ).status_code
            == 500
        )

        # 5. Multipart form.close() failure -> must NOT leak semaphore slot.
        monkeypatch.setattr(analysis_api, "_run_pipeline_in_worker", orig_worker)
        orig_form_close = FormData.close

        async def _broken_form_close(self: FormData) -> None:
            await orig_form_close(self)
            raise RuntimeError("simulated form.close failure")

        monkeypatch.setattr(FormData, "close", _broken_form_close)
        close_err_resp = client.post(
            "/api/v1/analyses",
            files={"file": ("close_err.exe", b"not a pe" * 10, "application/octet-stream")},
        )
        assert close_err_resp.status_code == 500

        # 6. Restore normal form.close() and confirm the single semaphore slot is free.
        monkeypatch.setattr(FormData, "close", orig_form_close)
        recovered = client.post(
            "/api/v1/analyses",
            files={"file": ("recovered.exe", pe_bytes, "application/octet-stream")},
        )
        assert recovered.status_code == 201


def test_cancellation_before_and_during_worker_execution_preserves_semaphore_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.datastructures import FormData, UploadFile

    from backend.api import analysis as analysis_api

    settings = Settings(
        database_path=tmp_path / "cancel.sqlite3",
        model_path=tmp_path / "missing.txt",
        max_concurrent_analyses=1,
    )
    app = create_app(settings=settings)
    pe_bytes = build_synthetic_pe()

    # Scenario A: Cancellation before worker startup (during request.form() or form.close())
    # releases capacity and prevents a delayed worker call from running or double-releasing.
    async def _test_cancel_before_worker() -> None:
        async with app.router.lifespan_context(app):
            semaphore: threading.BoundedSemaphore = app.state.analysis_semaphore
            entered_form = asyncio.Event()
            captured_worker: dict[str, Any] = {}

            class _FakeRequest:
                def __init__(self) -> None:
                    self.app = app

                async def form(self, **_kwargs: object) -> FormData:
                    entered_form.set()
                    await asyncio.Event().wait()  # wait until cancelled
                    raise AssertionError("unreachable")

            req = _FakeRequest()
            task = asyncio.create_task(analysis_api.create_analysis_endpoint(req))  # type: ignore[arg-type]
            await entered_form.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            # Capacity must have been released back to 1.
            assert semaphore.acquire(blocking=False) is True
            semaphore.release()

            # Also verify form.close() cancellation when worker has not started releases capacity.
            entered_close = asyncio.Event()

            class _FakeForm(FormData):
                async def close(self) -> None:
                    entered_close.set()
                    await asyncio.Event().wait()

            class _FakeBadUploadRequest:
                def __init__(self) -> None:
                    self.app = app

                async def form(self, **_kwargs: object) -> FormData:
                    return _FakeForm([("wrong", "value")])

            task2 = asyncio.create_task(
                analysis_api.create_analysis_endpoint(_FakeBadUploadRequest())  # type: ignore[arg-type]
            )
            await entered_close.wait()
            task2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task2

            assert semaphore.acquire(blocking=False) is True
            semaphore.release()

            # Verify delayed worker invocation after async exit is a no-op and does NOT
            # double-release BoundedSemaphore.
            entered_run = asyncio.Event()

            async def _fake_threadpool(fn: Any, **kwargs: Any) -> Any:
                captured_worker["fn"] = fn
                captured_worker["kwargs"] = kwargs
                entered_run.set()
                await asyncio.Event().wait()

            monkeypatch.setattr(analysis_api, "run_in_threadpool", _fake_threadpool)

            class _FakeValidUploadRequest:
                def __init__(self) -> None:
                    self.app = app

                async def form(self, **_kwargs: object) -> FormData:
                    import io

                    up = UploadFile(file=io.BytesIO(pe_bytes), filename="delayed.exe")
                    return FormData([("file", up)])

            task3 = asyncio.create_task(
                analysis_api.create_analysis_endpoint(_FakeValidUploadRequest())  # type: ignore[arg-type]
            )
            await entered_run.wait()
            task3.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task3

            # Slot already released by outer finally; calling delayed worker returns None
            # without releasing BoundedSemaphore a second time (which would raise ValueError).
            assert captured_worker["fn"](**captured_worker["kwargs"]) is None
            assert semaphore.acquire(blocking=False) is True
            semaphore.release()

    asyncio.run(_test_cancel_before_worker())

    # Scenario B: Cancellation while active worker thread is executing must NOT release
    # capacity prematurely; capacity releases exactly once when the worker finishes.
    async def _test_cancel_during_active_worker() -> None:
        async with app.router.lifespan_context(app):
            semaphore: threading.BoundedSemaphore = app.state.analysis_semaphore
            worker_entered = threading.Event()
            worker_release = threading.Event()
            worker_done = threading.Event()
            orig_worker = analysis_api._run_pipeline_in_worker

            def _blocking_worker(session_factory: object, **kwargs: object) -> object:
                worker_entered.set()
                assert worker_release.wait(timeout=5.0)
                try:
                    return orig_worker(session_factory, **kwargs)  # type: ignore[arg-type]
                finally:
                    worker_done.set()

            async def _abandoning_threadpool(fn: Any, **kwargs: Any) -> Any:
                return await anyio.to_thread.run_sync(
                    lambda: fn(**kwargs),
                    abandon_on_cancel=True,
                )

            monkeypatch.setattr(analysis_api, "_run_pipeline_in_worker", _blocking_worker)
            monkeypatch.setattr(analysis_api, "run_in_threadpool", _abandoning_threadpool)

            class _FakeValidUploadRequest:
                def __init__(self) -> None:
                    self.app = app

                async def form(self, **_kwargs: object) -> FormData:
                    import io

                    up = UploadFile(file=io.BytesIO(pe_bytes), filename="active.exe")
                    return FormData([("file", up)])

            task = asyncio.create_task(
                analysis_api.create_analysis_endpoint(_FakeValidUploadRequest())  # type: ignore[arg-type]
            )
            while not worker_entered.is_set():
                await asyncio.sleep(0.01)

            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            # Worker is STILL running -> capacity must remain held (acquire returns False).
            assert semaphore.acquire(blocking=False) is False

            # Let the worker finish -> capacity releases exactly once.
            worker_release.set()
            assert worker_done.wait(timeout=5.0)
            # Wait briefly for the worker's finally block to execute semaphore.release().
            for _ in range(50):
                if semaphore.acquire(blocking=False):
                    semaphore.release()
                    break
                await asyncio.sleep(0.01)
            else:
                raise AssertionError("Semaphore was not released after worker completed.")

    asyncio.run(_test_cancel_during_active_worker())


def test_bounded_model_and_metadata_reads_enforce_read_limit_against_growing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    small_file = tmp_path / "valid.txt"
    small_file.write_bytes(b"abc")
    assert (
        _read_bounded_bytes(
            small_file,
            max_bytes=10,
            missing_code="MISSING",
            label="Test",
        )
        == b"abc"
    )

    # Simulate a file whose stat().st_size passes (<= max_bytes=10) at inspection time,
    # but grows to > 10 bytes when read(). Verify read() is called with max_bytes + 1 (11)
    # and overflow is rejected with MODEL_SIZE_INVALID.
    growing_file = tmp_path / "growing.txt"
    growing_file.write_bytes(b"12345")  # stat size = 5 <= 10

    requested_sizes: list[int] = []

    class _GrowingHandle:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, n: int = -1) -> bytes:
            requested_sizes.append(n)
            # Return n bytes (11 bytes > max_bytes=10), without allocating anything larger.
            return b"x" * n if n > 0 else b"x" * 100

    orig_open = Path.open

    def _mock_open(self: Path, mode: str = "r", *args: object, **kwargs: object) -> Any:
        if self == growing_file and mode == "rb":
            return _GrowingHandle()
        return orig_open(self, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", _mock_open)

    with pytest.raises(ModelIntegrityError) as exc_info:
        _read_bounded_bytes(
            growing_file,
            max_bytes=10,
            missing_code="MODEL_NOT_FOUND",
            label="Model artifact",
        )
    assert exc_info.value.code == "MODEL_SIZE_INVALID"
    assert requested_sizes == [11]

    assert MAX_MODEL_ARTIFACT_BYTES == 50 * 1024 * 1024
    assert MAX_METADATA_FILE_BYTES == 1 * 1024 * 1024


def test_openapi_spec_documents_503_capacity_response(client: TestClient) -> None:
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    post_responses = resp.json()["paths"]["/api/v1/analyses"]["post"]["responses"]
    assert "201" in post_responses
    assert "503" in post_responses


def test_malformed_input_regression_matrix_returns_controlled_422_with_clean_db(
    client: TestClient,
) -> None:
    base = build_synthetic_pe()

    malformed_cases: list[bytes] = [
        b"MZ" + b"\x00" * 10,
    ]

    bad_lfanew = bytearray(base)
    struct.pack_into("<I", bad_lfanew, 0x3C, len(base) + 100)
    malformed_cases.append(bytes(bad_lfanew))

    bad_opt_size = bytearray(base)
    struct.pack_into("<H", bad_opt_size, 0x80 + 4 + 16, 16)
    malformed_cases.append(bytes(bad_opt_size))

    bad_headers_size = bytearray(base)
    struct.pack_into("<I", bad_headers_size, 0x80 + 24 + 60, len(base) + 512)
    malformed_cases.append(bytes(bad_headers_size))

    for idx, payload in enumerate(malformed_cases):
        resp = client.post(
            "/api/v1/analyses",
            files={"file": (f"malformed_{idx}.exe", payload, "application/octet-stream")},
        )
        assert resp.status_code == 422
        assert "Traceback" not in resp.text

    history = client.get("/api/v1/analyses")
    assert history.status_code == 200
    assert history.json()["total"] == 0
