"""Main Streamlit entrypoint for Schrödinger's Detector."""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure repository root is on sys.path when launched via `streamlit run frontend/app.py`.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import streamlit as st

from frontend.api_client import DetectorAPIClient
from frontend.components.history_view import render_history_view
from frontend.components.sidebar import render_sidebar
from frontend.components.submit_view import render_submit_view
from frontend.config import get_frontend_config


def _init_session_state() -> None:
    if "active_view" not in st.session_state:
        st.session_state["active_view"] = "Analyze Sample"
    if "selected_analysis_id" not in st.session_state:
        st.session_state["selected_analysis_id"] = None
    if "latest_analysis" not in st.session_state:
        st.session_state["latest_analysis"] = None
    if "latest_analysis_image" not in st.session_state:
        st.session_state["latest_analysis_image"] = None
    if "latest_analysis_image_error" not in st.session_state:
        st.session_state["latest_analysis_image_error"] = None
    if "history_offset" not in st.session_state:
        st.session_state["history_offset"] = 0
    if "history_selector_version" not in st.session_state:
        st.session_state["history_selector_version"] = 0
    if "prepared_report" not in st.session_state:
        st.session_state["prepared_report"] = None
    if "history_flash_success" not in st.session_state:
        st.session_state["history_flash_success"] = None
    if "notes_flash_success" not in st.session_state:
        st.session_state["notes_flash_success"] = None


def main() -> None:
    """Render the Schrödinger's Detector Streamlit application."""
    st.set_page_config(
        page_title="Schrödinger's Detector",
        layout="wide",
    )
    _init_session_state()

    try:
        config = get_frontend_config()
    except ValueError as exc:
        st.error(f"Invalid frontend configuration: {exc}")
        return

    client = DetectorAPIClient(config)

    selected_view, health_payload, health_error = render_sidebar(
        client,
        active_view=str(st.session_state["active_view"]),
    )
    st.session_state["active_view"] = selected_view

    st.title("Schrödinger's Detector — Static PE Analysis")
    st.info(
        "This prototype performs deterministic static PE structural analysis and "
        "binary grayscale visualization via the local FastAPI backend. "
        "Ransomware classification is reported honestly when no trained model is active."
    )

    if health_payload is None:
        st.error(
            health_error
            or "Backend service is unavailable. Start FastAPI before submitting files."
        )
        st.code(
            "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000",
            language="cmd",
        )
        return

    if selected_view == "Analyze Sample":
        render_submit_view(client)
    else:
        render_history_view(client)


if __name__ == "__main__":
    main()
