"""PE sample upload and live static analysis submission view."""

from __future__ import annotations

from collections.abc import MutableMapping
from typing import Any

import streamlit as st

from frontend.api_client import BackendAPIError, DetectorAPIClient, format_user_error
from frontend.components.analysis_view import (
    format_file_size,
    render_analysis_detail,
    sanitize_display_text,
)
from frontend.components.notes_panel import (
    clear_prepared_report,
    render_notes_section,
    render_report_export,
)


def execute_pe_submission(
    client: DetectorAPIClient,
    *,
    filename: str,
    raw_bytes: bytes,
    state: MutableMapping[str, Any],
) -> tuple[bool, str]:
    """Submit PE bytes to the backend, update session state, and clear stale results on failure."""
    clear_prepared_report(state)
    try:
        result = client.submit_analysis(filename, raw_bytes)
    except BackendAPIError as exc:
        state["latest_analysis"] = None
        state["latest_analysis_image"] = None
        state["latest_analysis_image_error"] = None
        return False, format_user_error(exc)

    image_bytes: bytes | None = None
    image_error: str | None = None
    if result.get("image_available"):
        try:
            image_bytes = client.get_analysis_image(int(result["id"]))
        except BackendAPIError as exc:
            image_error = format_user_error(exc)

    state["latest_analysis"] = result
    state["latest_analysis_image"] = image_bytes
    state["latest_analysis_image_error"] = image_error
    duration = result.get("duration_ms")
    duration_val = (
        float(duration)
        if isinstance(duration, (int, float)) and not isinstance(duration, bool)
        else 0.0
    )
    return (
        True,
        f"Static analysis #{result.get('id')} completed in {duration_val:.2f} ms.",
    )


def render_submit_view(client: DetectorAPIClient) -> None:
    """Render the file submission form and the latest analysis dashboard."""
    st.subheader("Submit Windows PE Executable")
    st.caption(
        f"Upload a harmless PE32/PE32+ fixture (maximum {format_file_size(client.config.max_upload_bytes)}). "
        "Files are analyzed statically without execution. "
        "Raw executable uploads are not intentionally retained; temporary upload buffering may occur."
    )

    uploaded_file = st.file_uploader(
        "Select a Windows PE file to analyze",
        type=None,
        accept_multiple_files=False,
        key="pe_upload_widget",
    )

    can_submit = False
    safe_filename = ""

    if uploaded_file is not None:
        safe_filename = sanitize_display_text(
            getattr(uploaded_file, "name", None),
            fallback="sample.bin",
        )
        raw_size = getattr(uploaded_file, "size", None)
        if isinstance(raw_size, int) and not isinstance(raw_size, bool):
            file_size = raw_size
        else:
            file_size = len(uploaded_file.getvalue())

        st.text(f"Selected: {safe_filename} — {format_file_size(file_size)}")

        if file_size == 0:
            st.error("Selected file is empty (0 bytes). Please select a valid PE executable.")
        elif file_size > client.config.max_upload_bytes:
            st.error(
                f"Selected file exceeds the maximum allowed upload size of "
                f"{format_file_size(client.config.max_upload_bytes)}."
            )
        else:
            can_submit = True

    if (
        st.button(
            "Analyze PE Sample",
            key="submit_pe_button",
            type="primary",
            disabled=not can_submit,
        )
        and uploaded_file is not None
    ):
        raw_bytes = uploaded_file.getvalue()
        if len(raw_bytes) == 0:
            st.error("Selected file is empty (0 bytes). Please select a valid PE executable.")
        elif len(raw_bytes) > client.config.max_upload_bytes:
            st.error(
                f"Selected file exceeds the maximum allowed upload size of "
                f"{format_file_size(client.config.max_upload_bytes)}."
            )
        else:
            with st.spinner("Running static PE analysis..."):
                ok, message = execute_pe_submission(
                    client,
                    filename=safe_filename,
                    raw_bytes=raw_bytes,
                    state=st.session_state,
                )
            if ok:
                st.success(message)
            else:
                st.error(message)

    latest = st.session_state.get("latest_analysis")
    if isinstance(latest, dict):
        latest_id = int(latest["id"])
        st.divider()
        render_report_export(
            client,
            analysis_id=latest_id,
            key_prefix=f"submit_{latest_id}",
        )
        st.divider()
        render_analysis_detail(
            latest,
            image_bytes=st.session_state.get("latest_analysis_image"),
            image_error=st.session_state.get("latest_analysis_image_error"),
            key_prefix=f"submit_{latest_id}",
        )

        def _refresh_latest_analysis() -> None:
            try:
                st.session_state["latest_analysis"] = client.get_analysis(latest_id)
            except BackendAPIError as exc:
                if exc.status_code == 404:
                    st.session_state["latest_analysis"] = None
                    st.session_state["latest_analysis_image"] = None
                    st.session_state["latest_analysis_image_error"] = None
                    clear_prepared_report(st.session_state, analysis_id=latest_id)

        st.divider()
        render_notes_section(
            client,
            analysis_id=latest_id,
            notes=list(latest.get("notes") or []),
            key_prefix=f"submit_{latest_id}",
            on_change=_refresh_latest_analysis,
        )
