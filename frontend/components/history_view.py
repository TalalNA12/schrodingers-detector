"""Analysis history browser, record reload, deletion, notes CRUD, and report export."""

from __future__ import annotations

from collections.abc import MutableMapping
from typing import Any

import pandas as pd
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


def build_history_dataframe(items: list[dict[str, Any]]) -> pd.DataFrame:
    """Build a summary DataFrame from GET /analyses paginated summary items."""
    columns = [
        "ID",
        "Filename",
        "Architecture",
        "Size",
        "SHA-256 (prefix)",
        "Prediction",
        "Duration (ms)",
        "Created (UTC)",
    ]
    rows: list[dict[str, Any]] = []
    for item in items:
        sample = item.get("sample") or {}
        prediction = item.get("prediction") or {}
        duration = item.get("duration_ms")
        duration_val = (
            round(float(duration), 2)
            if isinstance(duration, (int, float)) and not isinstance(duration, bool)
            else None
        )
        rows.append(
            {
                "ID": item.get("id"),
                "Filename": sanitize_display_text(sample.get("filename")),
                "Architecture": str(sample.get("architecture") or "N/A"),
                "Size": format_file_size(sample.get("file_size")),
                "SHA-256 (prefix)": str(sample.get("sha256") or "")[:12],
                "Prediction": str(prediction.get("status") or "not_evaluated"),
                "Duration (ms)": duration_val,
                "Created (UTC)": str(item.get("created_at") or "N/A"),
            }
        )
    return pd.DataFrame(rows, columns=columns)


def load_analysis_record(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
) -> tuple[dict[str, Any] | None, bytes | None, str | None, str | None]:
    """Fetch a persisted analysis record and its derived PNG image if available."""
    try:
        detail = client.get_analysis(analysis_id)
    except BackendAPIError as exc:
        return None, None, None, format_user_error(exc)

    image_bytes: bytes | None = None
    image_error: str | None = None
    if detail.get("image_available"):
        try:
            image_bytes = client.get_analysis_image(analysis_id)
        except BackendAPIError as exc:
            image_error = format_user_error(exc)

    return detail, image_bytes, image_error, None


def _selector_key(state: MutableMapping[str, Any]) -> str:
    """Return the versioned Streamlit selectbox key for history analysis inspection."""
    return f"history_selected_analysis_{int(state.get('history_selector_version') or 0)}"


def execute_delete_analysis(
    client: DetectorAPIClient,
    *,
    analysis_id: int,
    state: MutableMapping[str, Any],
) -> tuple[bool, str]:
    """Delete an analysis record and clear any matching UI session state."""
    try:
        client.delete_analysis(analysis_id)
    except BackendAPIError as exc:
        return False, format_user_error(exc)

    if state.get("selected_analysis_id") == analysis_id:
        state["selected_analysis_id"] = None

    selector_key = _selector_key(state)
    state.pop(selector_key, None)
    state.pop("history_selected_analysis", None)
    state.pop(f"confirm_delete_analysis_{analysis_id}", None)
    state["history_selector_version"] = int(state.get("history_selector_version") or 0) + 1

    latest = state.get("latest_analysis")
    if isinstance(latest, dict) and latest.get("id") == analysis_id:
        state["latest_analysis"] = None
        state["latest_analysis_image"] = None
        state["latest_analysis_image_error"] = None

    clear_prepared_report(state, analysis_id=analysis_id)
    return True, f"Analysis #{analysis_id} and its associated notes were deleted."


def _format_option_label(item: dict[str, Any]) -> str:
    sample = item.get("sample") or {}
    filename = sanitize_display_text(sample.get("filename"))
    sha_prefix = str(sample.get("sha256") or "")[:12]
    created_at = str(item.get("created_at") or "")
    return f"#{item.get('id')} — {filename} ({sha_prefix}) [{created_at}]"


def render_history_view(client: DetectorAPIClient) -> None:
    """Render persisted analysis history, record inspection, deletion, notes, and reports."""
    st.subheader("Analysis History")

    flash_success = st.session_state.pop("history_flash_success", None)
    if isinstance(flash_success, str) and flash_success:
        st.success(flash_success)

    ctrl_limit, ctrl_prev, ctrl_next, ctrl_refresh = st.columns([2, 1, 1, 1])
    with ctrl_limit:
        limit = int(
            st.selectbox(
                "Records per page",
                options=(10, 20, 50),
                index=1,
                key="history_limit_select",
            )
        )

    last_limit = st.session_state.get("history_last_limit")
    if last_limit is not None and int(last_limit) != limit:
        st.session_state["history_offset"] = 0
    st.session_state["history_last_limit"] = limit

    offset = max(0, int(st.session_state.get("history_offset") or 0))

    with ctrl_refresh:
        if st.button("Refresh", key="history_refresh_btn"):
            st.rerun()

    try:
        listing = client.list_analyses(limit=limit, offset=offset)
        total = int(listing.get("total") or 0)
        items = list(listing.get("items") or [])
        if offset > 0 and not items and total > 0:
            offset = ((total - 1) // limit) * limit
            st.session_state["history_offset"] = offset
            listing = client.list_analyses(limit=limit, offset=offset)
            total = int(listing.get("total") or 0)
            items = list(listing.get("items") or [])
    except BackendAPIError as exc:
        st.error(format_user_error(exc))
        return

    with ctrl_prev:
        if st.button("Previous", key="history_prev_btn", disabled=offset <= 0):
            st.session_state["history_offset"] = max(0, offset - limit)
            st.rerun()

    with ctrl_next:
        has_next = offset + len(items) < total
        if st.button("Next", key="history_next_btn", disabled=not has_next):
            st.session_state["history_offset"] = offset + limit
            st.rerun()

    if total == 0:
        st.info(
            "No analyses recorded yet. Submit a harmless PE fixture in 'Analyze Sample' "
            "to create one."
        )
        return

    start_idx = offset + 1
    end_idx = offset + len(items)
    st.caption(f"Showing {start_idx}–{end_idx} of {total} persisted analyses (newest first).")
    st.dataframe(build_history_dataframe(items), width="stretch", hide_index=True)

    if not items:
        return

    option_ids = [int(item["id"]) for item in items]
    labels_by_id = {int(item["id"]): _format_option_label(item) for item in items}

    current_selected = st.session_state.get("selected_analysis_id")
    default_id = current_selected if current_selected in option_ids else option_ids[0]
    selector_key = _selector_key(st.session_state)
    if st.session_state.get(selector_key) not in option_ids:
        st.session_state[selector_key] = default_id

    selected_id = int(
        st.selectbox(
            "Inspect Persisted Analysis",
            options=option_ids,
            format_func=lambda aid: labels_by_id.get(aid, f"#{aid}"),
            key=selector_key,
        )
    )
    st.session_state["selected_analysis_id"] = selected_id

    detail, image_bytes, image_error, load_error = load_analysis_record(
        client,
        analysis_id=selected_id,
    )
    if load_error or detail is None:
        st.error(load_error or "Could not load selected analysis.")
        return

    st.divider()
    export_col, delete_col = st.columns(2)
    with export_col:
        render_report_export(
            client,
            analysis_id=selected_id,
            key_prefix=f"history_{selected_id}",
        )
    with delete_col:
        confirm_delete = st.checkbox(
            "Confirm permanent deletion of this analysis and its notes",
            key=f"confirm_delete_analysis_{selected_id}",
        )
        if st.button(
            "Delete Analysis",
            key=f"delete_analysis_btn_{selected_id}",
            disabled=not confirm_delete,
        ):
            ok, msg = execute_delete_analysis(
                client,
                analysis_id=selected_id,
                state=st.session_state,
            )
            if ok:
                st.session_state["history_flash_success"] = msg
                st.rerun()
            else:
                st.error(msg)

    st.divider()
    render_analysis_detail(
        detail,
        image_bytes=image_bytes,
        image_error=image_error,
        key_prefix=f"history_{selected_id}",
    )

    def _sync_latest_analysis() -> None:
        latest = st.session_state.get("latest_analysis")
        if not isinstance(latest, dict) or latest.get("id") != selected_id:
            return
        try:
            st.session_state["latest_analysis"] = client.get_analysis(selected_id)
        except BackendAPIError as exc:
            if exc.status_code == 404:
                st.session_state["latest_analysis"] = None
                st.session_state["latest_analysis_image"] = None
                st.session_state["latest_analysis_image_error"] = None
                clear_prepared_report(st.session_state, analysis_id=selected_id)

    st.divider()
    render_notes_section(
        client,
        analysis_id=selected_id,
        notes=list(detail.get("notes") or []),
        key_prefix=f"history_{selected_id}",
        on_change=_sync_latest_analysis,
    )
