"""Reusable analyst note CRUD and JSON forensic report export UI components."""

from __future__ import annotations

from collections.abc import Callable, MutableMapping
from typing import Any

import streamlit as st

from frontend.api_client import BackendAPIError, DetectorAPIClient, format_user_error

MIN_NOTE_LENGTH: int = 1
MAX_NOTE_LENGTH: int = 2000


def validate_note_content(raw_content: Any) -> tuple[bool, str]:
    """Validate and trim analyst note text matching the 1-2000 character contract."""
    if not isinstance(raw_content, str):
        return False, "Note content must be a text string."
    trimmed = raw_content.strip()
    if len(trimmed) < MIN_NOTE_LENGTH:
        return False, "Note content must not be empty."
    if len(trimmed) > MAX_NOTE_LENGTH:
        return False, f"Note content must be at most {MAX_NOTE_LENGTH} characters."
    return True, trimmed


def clear_prepared_report(
    state: MutableMapping[str, Any],
    *,
    analysis_id: int | None = None,
) -> None:
    """Clear any cached prepared JSON report globally or for a specific analysis."""
    prepared = state.get("prepared_report")
    if not isinstance(prepared, dict):
        state["prepared_report"] = None
        return
    if analysis_id is None or prepared.get("analysis_id") == analysis_id:
        state["prepared_report"] = None


def execute_prepare_report(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    state: MutableMapping[str, Any],
) -> tuple[bool, str]:
    """Fetch a downloadable JSON report from the backend and store it in state."""
    try:
        filename, report_bytes = client.download_report(analysis_id)
    except BackendAPIError as exc:
        clear_prepared_report(state, analysis_id=analysis_id)
        return False, format_user_error(exc)

    state["prepared_report"] = {
        "analysis_id": analysis_id,
        "filename": filename,
        "content": report_bytes,
    }
    return True, f"JSON report ready: {filename}"


def execute_create_note(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    raw_content: str,
    state: MutableMapping[str, Any],
) -> tuple[bool, str, dict[str, Any] | None]:
    """Validate and create an analyst note via the backend API."""
    valid, result_or_err = validate_note_content(raw_content)
    if not valid:
        return False, result_or_err, None

    try:
        note = client.create_note(analysis_id, result_or_err)
    except BackendAPIError as exc:
        return False, format_user_error(exc), None

    clear_prepared_report(state, analysis_id=analysis_id)
    return True, "Analyst note added.", note


def execute_update_note(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    note_id: int,
    raw_content: str,
    state: MutableMapping[str, Any],
) -> tuple[bool, str, dict[str, Any] | None]:
    """Validate and update an existing analyst note via the backend API."""
    valid, result_or_err = validate_note_content(raw_content)
    if not valid:
        return False, result_or_err, None

    try:
        note = client.update_note(note_id, result_or_err)
    except BackendAPIError as exc:
        return False, format_user_error(exc), None

    clear_prepared_report(state, analysis_id=analysis_id)
    return True, "Analyst note updated.", note


def execute_delete_note(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    note_id: int,
    state: MutableMapping[str, Any],
) -> tuple[bool, str]:
    """Delete an analyst note via the backend API."""
    try:
        client.delete_note(note_id)
    except BackendAPIError as exc:
        return False, format_user_error(exc)

    clear_prepared_report(state, analysis_id=analysis_id)
    return True, "Analyst note deleted."


def render_report_export(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    key_prefix: str,
) -> None:
    """Render on-demand JSON forensic report preparation and download controls."""
    if st.button(
        "Prepare JSON Report",
        key=f"{key_prefix}_prepare_report_{analysis_id}",
    ):
        ok, message = execute_prepare_report(
            client,
            analysis_id=analysis_id,
            state=st.session_state,
        )
        if ok:
            st.success(message)
        else:
            st.error(message)

    prepared = st.session_state.get("prepared_report")
    if isinstance(prepared, dict) and prepared.get("analysis_id") == analysis_id:
        st.download_button(
            "Download JSON Report",
            data=prepared["content"],
            file_name=str(prepared.get("filename") or f"analysis-{analysis_id}.json"),
            mime="application/json",
            key=f"{key_prefix}_download_report_{analysis_id}",
        )
        st.caption("JSON report excludes raw executable payloads and binary image bytes.")


def render_notes_section(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    notes: list[dict[str, Any]],
    key_prefix: str,
    on_change: Callable[[], None] | None = None,
) -> None:
    """Render analyst notes list, edit/delete actions, and new-note form."""
    st.subheader(f"Analyst Notes ({len(notes)})")

    flash_success = st.session_state.pop("notes_flash_success", None)
    if isinstance(flash_success, str) and flash_success:
        st.success(flash_success)

    if not notes:
        st.info("No analyst notes attached to this analysis yet.")
    else:
        for note in notes:
            note_id = int(note["id"])
            created_at = str(note.get("created_at") or "N/A")
            updated_at = str(note.get("updated_at") or "N/A")
            note_content = str(note.get("content") or "")

            with st.container(border=True):
                st.caption(
                    f"Note #{note_id} | Created: `{created_at}` | Updated: `{updated_at}`"
                )
                st.text(note_content)

                with st.expander("Edit or Delete Note"):
                    edited_text = st.text_area(
                        "Note Content",
                        value=note_content,
                        max_chars=MAX_NOTE_LENGTH,
                        key=f"{key_prefix}_edit_note_{note_id}",
                    )
                    save_col, del_col = st.columns(2)
                    with save_col:
                        if st.button(
                            "Save Changes",
                            key=f"{key_prefix}_save_note_{note_id}",
                        ):
                            ok, msg, _ = execute_update_note(
                                client,
                                analysis_id=analysis_id,
                                note_id=note_id,
                                raw_content=edited_text,
                                state=st.session_state,
                            )
                            if ok:
                                if on_change is not None:
                                    on_change()
                                st.session_state["notes_flash_success"] = msg
                                st.rerun()
                            else:
                                st.error(msg)
                    with del_col:
                        if st.button(
                            "Delete Note",
                            key=f"{key_prefix}_delete_note_{note_id}",
                        ):
                            ok, msg = execute_delete_note(
                                client,
                                analysis_id=analysis_id,
                                note_id=note_id,
                                state=st.session_state,
                            )
                            if ok:
                                if on_change is not None:
                                    on_change()
                                st.session_state["notes_flash_success"] = msg
                                st.rerun()
                            else:
                                st.error(msg)

    with st.form(key=f"{key_prefix}_new_note_form", clear_on_submit=True):
        new_note_text = st.text_area(
            "New Analyst Note (1–2000 characters)",
            max_chars=MAX_NOTE_LENGTH,
            key=f"{key_prefix}_new_note_text",
        )
        submitted = st.form_submit_button("Add Note", type="primary")
        if submitted:
            ok, msg, _ = execute_create_note(
                client,
                analysis_id=analysis_id,
                raw_content=new_note_text,
                state=st.session_state,
            )
            if ok:
                if on_change is not None:
                    on_change()
                st.session_state["notes_flash_success"] = msg
                st.rerun()
            else:
                st.error(msg)
