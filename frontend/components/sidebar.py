"""Sidebar navigation, live backend health indicator, and safety notices."""

from __future__ import annotations

from typing import Any

import streamlit as st

from frontend.api_client import BackendAPIError, DetectorAPIClient, format_user_error

NAV_OPTIONS: tuple[str, ...] = ("Analyze Sample", "Analysis History")


def render_sidebar(
    client: DetectorAPIClient,
    *,
    active_view: str,
) -> tuple[str, dict[str, Any] | None, str | None]:
    """Render sidebar navigation, backend health state, and safety notice."""
    with st.sidebar:
        st.title("Schrödinger's Detector")
        st.caption("FYP-I Static PE Analysis Prototype (`v0.1.0-fyp1`)")

        default_index = NAV_OPTIONS.index(active_view) if active_view in NAV_OPTIONS else 0
        selected_view = st.radio(
            "Navigation",
            options=NAV_OPTIONS,
            index=default_index,
            key="nav_view_radio",
        )

        st.divider()
        st.subheader("Backend Status")

        health_payload: dict[str, Any] | None = None
        health_error: str | None = None
        try:
            health_payload = client.get_health()
        except BackendAPIError as exc:
            health_error = format_user_error(exc)

        if health_payload is not None:
            st.success("Connected")
            st.caption(f"API: `{client.config.api_base_url}`")
            model_available = bool(health_payload.get("model_available", False))
            if model_available:
                st.info("Classifier: Model loaded")
            else:
                st.info("Classifier: Disabled — static analysis only (`not_evaluated`)")
        else:
            st.error("Backend Unavailable")
            st.caption(f"API: `{client.config.api_base_url}`")
            if health_error:
                st.caption(health_error)

        st.divider()
        st.warning(
            "Static PE analysis only. Use harmless PE fixtures during development; "
            "file safety is not established."
        )

    return str(selected_view), health_payload, health_error
