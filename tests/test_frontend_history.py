"""Unit and real-API integration tests for TY-4 history, notes CRUD, deletion, and reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pandas as pd
import pytest
import requests
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from frontend.api_client import DetectorAPIClient
from frontend.components.analysis_view import escape_markdown
from frontend.components.history_view import (
    build_history_dataframe,
    execute_delete_analysis,
    load_analysis_record,
)
from frontend.components.notes_panel import (
    MAX_NOTE_LENGTH,
    execute_create_note,
    execute_delete_note,
    execute_prepare_report,
    execute_update_note,
    validate_note_content,
)
from frontend.config import FrontendConfig
from tests.pe_fixtures import build_synthetic_pe

_APP_PATH = Path(__file__).resolve().parent.parent / "frontend" / "app.py"


class _TestClientSession(requests.Session):
    """Bridge requests.Session calls directly to a FastAPI TestClient instance."""

    def __init__(self, test_client: TestClient) -> None:
        super().__init__()
        self._test_client = test_client
        self.requests: list[tuple[str, str]] = []

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        parsed = urlsplit(url)
        self.requests.append((method.upper(), parsed.path))
        kwargs.pop("timeout", None)
        backend_resp = self._test_client.request(method, parsed.path, **kwargs)
        out = requests.Response()
        out.status_code = backend_resp.status_code
        out._content = backend_resp.content
        out.headers.update(dict(backend_resp.headers))
        return out


def test_build_history_dataframe_formats_safely() -> None:
    df = build_history_dataframe(
        [
            {
                "id": 3,
                "sample": {
                    "id": 1,
                    "sha256": "a" * 64,
                    "filename": "../../bad\x00path/sample.exe",
                    "file_size": 2048,
                    "architecture": "PE32",
                },
                "status": "complete",
                "prediction": {"status": "not_evaluated"},
                "created_at": "2026-12-10T10:00:00Z",
                "duration_ms": 14.236,
            },
            {
                "id": 4,
                "sample": {"filename": "..", "file_size": None, "sha256": ""},
                "prediction": {},
                "duration_ms": True,
            },
        ]
    )
    assert list(df["ID"]) == [3, 4]
    assert list(df["Filename"]) == ["sample.exe", "unnamed.bin"]
    assert list(df["Size"]) == ["2.00 KiB (2,048 B)", "N/A"]
    assert list(df["SHA-256 (prefix)"]) == ["a" * 12, ""]
    assert list(df["Prediction"]) == ["not_evaluated", "not_evaluated"]
    assert df.iloc[0]["Duration (ms)"] == 14.24
    assert pd.isna(df.iloc[1]["Duration (ms)"])


def test_validate_note_content_bounds() -> None:
    assert validate_note_content("") == (False, "Note content must not be empty.")
    assert validate_note_content("   \n\t  ") == (False, "Note content must not be empty.")
    assert validate_note_content(None) == (False, "Note content must be a text string.")
    assert validate_note_content("x" * (MAX_NOTE_LENGTH + 1))[0] is False
    assert validate_note_content("  Valid note  ") == (True, "Valid note")
    assert validate_note_content("x" * MAX_NOTE_LENGTH) == (True, "x" * MAX_NOTE_LENGTH)


def test_end_to_end_notes_crud_report_export_and_deletion_via_real_api(
    client: TestClient,
) -> None:
    api_client = DetectorAPIClient(FrontendConfig(), session=_TestClientSession(client))
    pe_bytes = build_synthetic_pe(
        is_pe64=True,
        imports_by_dll=[("KERNEL32.dll", ["CreateFileW"])],
    )
    created = api_client.submit_analysis("persisted_fixture.exe", pe_bytes)
    analysis_id = int(created["id"])
    sha256 = created["sample"]["sha256"]

    state: dict[str, Any] = {
        "selected_analysis_id": analysis_id,
        "history_selector_version": 0,
        "history_selected_analysis_0": analysis_id,
        "history_selected_analysis": analysis_id,
        f"confirm_delete_analysis_{analysis_id}": True,
        "latest_analysis": created,
        "latest_analysis_image": b"cached",
        "latest_analysis_image_error": None,
        "prepared_report": None,
    }

    # 1. Create note
    ok_create, msg_create, created_note = execute_create_note(
        api_client,
        analysis_id=analysis_id,
        raw_content="  Initial static review note  ",
        state=state,
    )
    assert ok_create is True
    assert "added" in msg_create.lower()
    assert created_note is not None
    assert created_note["content"] == "Initial static review note"
    note_id = int(created_note["id"])

    # 2. Update note
    ok_update, msg_update, updated_note = execute_update_note(
        api_client,
        analysis_id=analysis_id,
        note_id=note_id,
        raw_content="Updated static review note",
        state=state,
    )
    assert ok_update is True
    assert "updated" in msg_update.lower()
    assert updated_note is not None
    assert updated_note["content"] == "Updated static review note"

    # 3. Reload analysis detail & derived PNG from backend persistence
    detail, image_bytes, image_error, load_error = load_analysis_record(
        api_client,
        analysis_id=analysis_id,
    )
    assert load_error is None
    assert image_error is None
    assert detail is not None
    assert detail["id"] == analysis_id
    assert [n["content"] for n in detail["notes"]] == ["Updated static review note"]
    assert image_bytes is not None
    assert image_bytes.startswith(b"\x89PNG\r\n\x1a\n")

    # 4. Prepare JSON report and verify actual contents & exclusion of raw/image bytes
    ok_rep, rep_msg = execute_prepare_report(
        api_client,
        analysis_id=analysis_id,
        state=state,
    )
    assert ok_rep is True
    assert f"analysis-{analysis_id}-{sha256[:12]}.json" in rep_msg
    prepared = state["prepared_report"]
    assert prepared is not None
    report_obj = json.loads(prepared["content"].decode("utf-8"))
    assert report_obj["id"] == analysis_id
    assert report_obj["sample"]["sha256"] == sha256
    assert report_obj["notes"][0]["content"] == "Updated static review note"
    assert "image_png" not in report_obj
    assert "raw_bytes" not in report_obj

    # 5. Delete note and verify prepared report cache is invalidated
    ok_del_note, _ = execute_delete_note(
        api_client,
        analysis_id=analysis_id,
        note_id=note_id,
        state=state,
    )
    assert ok_del_note is True
    assert state["prepared_report"] is None
    reloaded_after_note_del, _, _, _ = load_analysis_record(api_client, analysis_id=analysis_id)
    assert reloaded_after_note_del is not None
    assert reloaded_after_note_del["notes"] == []

    # 6. Prepare report again then delete entire analysis and verify full state cleanup
    execute_prepare_report(api_client, analysis_id=analysis_id, state=state)
    assert state["prepared_report"] is not None

    ok_del_analysis, del_msg = execute_delete_analysis(
        api_client,
        analysis_id=analysis_id,
        state=state,
    )
    assert ok_del_analysis is True
    assert str(analysis_id) in del_msg
    assert state["selected_analysis_id"] is None
    assert state["history_selector_version"] == 1
    assert "history_selected_analysis_0" not in state
    assert "history_selected_analysis" not in state
    assert f"confirm_delete_analysis_{analysis_id}" not in state
    assert state["latest_analysis"] is None
    assert state["latest_analysis_image"] is None
    assert state["prepared_report"] is None

    missing_detail, _, _, missing_err = load_analysis_record(api_client, analysis_id=analysis_id)
    assert missing_detail is None
    assert missing_err is not None


def test_history_and_notes_error_paths(client: TestClient) -> None:
    api_client = DetectorAPIClient(FrontendConfig(), session=_TestClientSession(client))
    state: dict[str, Any] = {}

    ok_empty, msg_empty, _ = execute_create_note(
        api_client,
        analysis_id=1,
        raw_content="   ",
        state=state,
    )
    assert ok_empty is False
    assert "empty" in msg_empty.lower()

    ok_missing, msg_missing, _ = execute_create_note(
        api_client,
        analysis_id=9999,
        raw_content="Note for missing record",
        state=state,
    )
    assert ok_missing is False
    assert "not found" in msg_missing.lower()

    ok_del_missing, msg_del_missing = execute_delete_analysis(
        api_client,
        analysis_id=9999,
        state=state,
    )
    assert ok_del_missing is False
    assert "not found" in msg_del_missing.lower()


def test_streamlit_history_view_renders_empty_and_populated_states(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session_adapter = _TestClientSession(client)
    monkeypatch.setattr(
        DetectorAPIClient,
        "__init__",
        lambda self, config=None, *, session=None: _init_client_with_adapter(
            self, session_adapter
        ),
    )

    # 1. Empty database history view
    empty_app = AppTest.from_file(str(_APP_PATH))
    empty_app.session_state["active_view"] = "Analysis History"
    empty_app.run(timeout=10)
    assert not empty_app.exception
    assert any("no analyses recorded" in info.value.lower() for info in empty_app.info)

    # 2. Populate a real analysis + analyst note, then reload Analysis History
    direct_client = DetectorAPIClient(FrontendConfig(), session=session_adapter)
    pe_bytes = build_synthetic_pe(
        is_pe64=False,
        imports_by_dll=[("KERNEL32.dll", ["CreateFileW"])],
    )
    created = direct_client.submit_analysis("history_ui_test.exe", pe_bytes)
    direct_client.create_note(int(created["id"]), "Persisted analyst observation")

    populated_app = AppTest.from_file(str(_APP_PATH))
    populated_app.session_state["active_view"] = "Analysis History"
    populated_app.run(timeout=10)

    assert not populated_app.exception
    assert any(escape_markdown("history_ui_test.exe") in sub.value for sub in populated_app.subheader)
    assert any("Persisted analyst observation" in txt.value for txt in populated_app.text)
    assert any(btn.label == "Prepare JSON Report" for btn in populated_app.button)
    assert any("Confirm permanent deletion" in cb.label for cb in populated_app.checkbox)


def test_streamlit_history_interactive_report_prepare_and_delete_rerun(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session_adapter = _TestClientSession(client)
    monkeypatch.setattr(
        DetectorAPIClient,
        "__init__",
        lambda self, config=None, *, session=None: _init_client_with_adapter(
            self, session_adapter
        ),
    )

    direct_client = DetectorAPIClient(FrontendConfig(), session=session_adapter)
    first = direct_client.submit_analysis("first_sample.exe", build_synthetic_pe(is_pe64=False))
    second = direct_client.submit_analysis("second_sample.exe", build_synthetic_pe(is_pe64=True))
    first_id = int(first["id"])
    second_id = int(second["id"])

    app = AppTest.from_file(str(_APP_PATH))
    app.session_state["active_view"] = "Analysis History"
    app.run(timeout=10)
    assert not app.exception
    # Newest first: second_sample.exe is selected initially.
    assert any(escape_markdown("second_sample.exe") in sub.value for sub in app.subheader)

    # Click "Prepare JSON Report"
    prep_btn = next(b for b in app.button if b.label == "Prepare JSON Report")
    prep_btn.click().run(timeout=10)
    assert not app.exception
    prepared = app.session_state["prepared_report"]
    assert prepared is not None
    assert prepared["analysis_id"] == second_id
    report_json = json.loads(prepared["content"].decode("utf-8"))
    assert report_json["id"] == second_id
    assert "image_png" not in report_json
    assert "raw_bytes" not in report_json

    # Confirm deletion and click "Delete Analysis" -> triggers rerun onto remaining record
    confirm_cb = next(cb for cb in app.checkbox if "Confirm permanent deletion" in cb.label)
    confirm_cb.check().run(timeout=10)
    assert not app.exception

    del_btn = next(b for b in app.button if b.label == "Delete Analysis")
    del_btn.click().run(timeout=10)
    assert not app.exception

    # Verify DB now has 1 record and UI cleanly selected the remaining analysis
    listing = direct_client.list_analyses()
    assert listing["total"] == 1
    assert [item["id"] for item in listing["items"]] == [first_id]
    assert any("were deleted" in s.value for s in app.success)
    assert any(escape_markdown("first_sample.exe") in sub.value for sub in app.subheader)


def _init_client_with_adapter(
    api_client: DetectorAPIClient,
    session_adapter: requests.Session,
) -> None:
    api_client.config = FrontendConfig()
    api_client._session = session_adapter
    api_client._base_url = api_client.config.api_base_url.rstrip("/")


def test_delete_analysis_resets_selector_state_confirmation_final_record_and_pagination(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session_adapter = _TestClientSession(client)
    monkeypatch.setattr(
        DetectorAPIClient,
        "__init__",
        lambda self, config=None, *, session=None: _init_client_with_adapter(
            self, session_adapter
        ),
    )

    direct_client = DetectorAPIClient(FrontendConfig(), session=session_adapter)
    first = direct_client.submit_analysis("first_sample.exe", build_synthetic_pe(is_pe64=False))
    second = direct_client.submit_analysis("second_sample.exe", build_synthetic_pe(is_pe64=True))
    first_id = int(first["id"])
    second_id = int(second["id"])

    app = AppTest.from_file(str(_APP_PATH))
    app.session_state["active_view"] = "Analysis History"
    app.run(timeout=10)
    assert not app.exception

    # Before deletion: newest (#2) is selected in the Inspect Persisted Analysis selectbox.
    sb_before = next(sb for sb in app.selectbox if sb.label == "Inspect Persisted Analysis")
    assert sb_before.value == second_id
    assert any(opt.startswith(f"#{second_id} — ") for opt in sb_before.proto.options)

    # Prepare report and delete #2
    next(b for b in app.button if b.label == "Prepare JSON Report").click().run(timeout=10)
    assert app.session_state["prepared_report"]["analysis_id"] == second_id

    next(cb for cb in app.checkbox if "Confirm permanent deletion" in cb.label).check().run(
        timeout=10
    )
    session_adapter.requests.clear()
    next(b for b in app.button if b.label == "Delete Analysis").click().run(timeout=10)
    assert not app.exception

    # Strictly one DELETE request for #2 (no duplicate delete calls)
    delete_calls_2 = [
        req for req in session_adapter.requests if req[0] == "DELETE" and "/analyses/" in req[1]
    ]
    assert delete_calls_2 == [("DELETE", f"/api/v1/analyses/{second_id}")]

    # Freshly mounted selectbox with explicit set_value=True and raw_value pointing to #1
    sb_after = next(sb for sb in app.selectbox if sb.label == "Inspect Persisted Analysis")
    assert sb_after.proto.id != sb_before.proto.id
    assert sb_after.proto.set_value is True
    assert sb_after.proto.raw_value.startswith(f"#{first_id} — ")
    assert sb_after.value == first_id
    assert not any(opt.startswith(f"#{second_id} — ") for opt in sb_after.proto.options)
    assert app.session_state["prepared_report"] is None
    assert f"confirm_delete_analysis_{second_id}" not in app.session_state

    # Now delete the final remaining analysis (#1)
    next(cb for cb in app.checkbox if "Confirm permanent deletion" in cb.label).check().run(
        timeout=10
    )
    session_adapter.requests.clear()
    next(b for b in app.button if b.label == "Delete Analysis").click().run(timeout=10)
    assert not app.exception

    delete_calls_1 = [
        req for req in session_adapter.requests if req[0] == "DELETE" and "/analyses/" in req[1]
    ]
    assert delete_calls_1 == [("DELETE", f"/api/v1/analyses/{first_id}")]
    assert direct_client.list_analyses()["total"] == 0
    assert not any(sb.label == "Inspect Persisted Analysis" for sb in app.selectbox)
    assert any("no analyses recorded" in info.value.lower() for info in app.info)
    assert app.session_state["selected_analysis_id"] is None

    # Pagination step-back: if offset points past end of list, steps back to valid last page
    third = direct_client.submit_analysis("page_sample.exe", build_synthetic_pe(is_pe64=False))
    third_id = int(third["id"])
    paged_app = AppTest.from_file(str(_APP_PATH))
    paged_app.session_state["active_view"] = "Analysis History"
    paged_app.session_state["history_offset"] = 20
    paged_app.run(timeout=10)
    assert not paged_app.exception
    assert paged_app.session_state["history_offset"] == 0
    sb_paged = next(
        sb for sb in paged_app.selectbox if sb.label == "Inspect Persisted Analysis"
    )
    assert sb_paged.value == third_id
    assert sb_paged.proto.set_value is True
