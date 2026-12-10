"""Reusable structural PE analysis evidence renderer for Streamlit views."""

from __future__ import annotations

import html
import re
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

PE_V1_FEATURE_ORDER: tuple[str, ...] = (
    "file_size",
    "is_pe64",
    "entry_point_rva",
    "image_size",
    "headers_size",
    "section_count",
    "readable_section_count",
    "writable_section_count",
    "executable_section_count",
    "wx_section_count",
    "mean_section_entropy",
    "max_section_entropy",
    "min_section_entropy",
    "high_entropy_section_count",
    "total_section_raw_size",
    "total_section_virtual_size",
    "imported_dll_count",
    "imported_function_count",
    "ordinal_import_count",
    "crypto_import_count",
    "filesystem_import_count",
    "process_import_count",
    "registry_import_count",
    "other_import_count",
)

IMPORT_CATEGORIES: tuple[str, ...] = (
    "crypto",
    "filesystem",
    "process",
    "registry",
    "other",
)

HIGH_ENTROPY_THRESHOLD: float = 7.0
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MARKDOWN_ESCAPE_RE = re.compile(r"([\\`*{}\[\]()#+\-!$|~<>_])")


def _sanitize_inline_code(value: Any, *, fallback: str = "unknown") -> str:
    """Clean untrusted text for safe inline Markdown backtick spans without backslashes."""
    if value is None:
        return fallback
    cleaned = _CONTROL_CHARS_RE.sub("", str(value)).replace("`", "").strip()
    return cleaned or fallback


def sanitize_display_text(value: Any, *, fallback: str = "unnamed.bin") -> str:
    """Strip directory paths and control characters for safe UI text display."""
    if value is None:
        return fallback
    basename = str(value).replace("\\", "/").split("/")[-1]
    cleaned = _CONTROL_CHARS_RE.sub("", basename).strip()
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned


def escape_markdown(text: str) -> str:
    """Escape Markdown, HTML angle brackets, and math delimiters in untrusted text."""
    return _MARKDOWN_ESCAPE_RE.sub(r"\\\1", text)


def format_file_size(num_bytes: int | None) -> str:
    """Format a byte count into a human-readable size string."""
    if num_bytes is None or isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
        return "N/A"
    if num_bytes < 0:
        return "N/A"
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KiB ({num_bytes:,} B)"
    return f"{num_bytes / (1024 * 1024):.2f} MiB ({num_bytes:,} B)"


def format_hex(value: Any) -> str:
    """Format an integer value as hexadecimal, or return 'N/A' safely."""
    if isinstance(value, bool) or not isinstance(value, int):
        return "N/A"
    return f"0x{value:X}"


def format_section_permissions(section: dict[str, Any]) -> str:
    """Render RWX permission flags as a 3-character string (e.g. 'R-X', 'RWX')."""
    r = "R" if section.get("readable") else "-"
    w = "W" if section.get("writable") else "-"
    x = "X" if section.get("executable") else "-"
    return f"{r}{w}{x}"


def build_sections_dataframe(sections: list[dict[str, Any]]) -> pd.DataFrame:
    """Build a display DataFrame of PE sections and entropy indicators."""
    columns = [
        "Section",
        "Raw Offset",
        "Raw Size (B)",
        "Virtual Size (B)",
        "Entropy",
        "Permissions",
        "W+X",
        "High Entropy (>7.0)",
    ]
    rows: list[dict[str, Any]] = []
    for sec in sections:
        entropy_val = sec.get("entropy")
        if isinstance(entropy_val, (int, float)) and not isinstance(entropy_val, bool):
            entropy_str = f"{float(entropy_val):.4f}"
            high_entropy = float(entropy_val) > HIGH_ENTROPY_THRESHOLD
        else:
            entropy_str = "N/A (empty)"
            high_entropy = False

        writable = bool(sec.get("writable"))
        executable = bool(sec.get("executable"))
        rows.append(
            {
                "Section": str(sec.get("name") or "<unnamed>"),
                "Raw Offset": format_hex(sec.get("raw_offset")),
                "Raw Size (B)": int(sec.get("raw_size") or 0),
                "Virtual Size (B)": int(sec.get("virtual_size") or 0),
                "Entropy": entropy_str,
                "Permissions": format_section_permissions(sec),
                "W+X": writable and executable,
                "High Entropy (>7.0)": high_entropy,
            }
        )
    return pd.DataFrame(rows, columns=columns)


def build_imports_dataframe(imports: list[dict[str, Any]]) -> pd.DataFrame:
    """Build a display DataFrame of normal PE import entries."""
    columns = ["DLL", "Function", "Ordinal", "Category"]
    rows: list[dict[str, Any]] = []
    for imp in imports:
        func_name = imp.get("function_name")
        ordinal = imp.get("ordinal")
        rows.append(
            {
                "DLL": str(imp.get("dll_name") or ""),
                "Function": str(func_name) if func_name else "<ordinal>",
                "Ordinal": str(ordinal) if ordinal is not None else "-",
                "Category": str(imp.get("category") or "other"),
            }
        )
    return pd.DataFrame(rows, columns=columns)


def build_import_category_summary(imports: list[dict[str, Any]]) -> pd.DataFrame:
    """Count imported functions across deterministic pe-api-v1 categories."""
    counts: dict[str, int] = dict.fromkeys(IMPORT_CATEGORIES, 0)
    for imp in imports:
        cat = str(imp.get("category") or "other")
        if cat not in counts:
            counts["other"] += 1
        else:
            counts[cat] += 1
    rows = [{"Category": cat, "Count": counts[cat]} for cat in IMPORT_CATEGORIES]
    return pd.DataFrame(rows, columns=["Category", "Count"])


def build_entropy_chart(sections: list[dict[str, Any]]) -> go.Figure | None:
    """Create a Plotly bar chart of Shannon entropy for non-empty PE sections."""
    labels: list[str] = []
    values: list[float] = []
    colors: list[str] = []

    for idx, sec in enumerate(sections):
        entropy_val = sec.get("entropy")
        if isinstance(entropy_val, (int, float)) and not isinstance(entropy_val, bool):
            val = float(entropy_val)
            raw_name = html.escape(
                _CONTROL_CHARS_RE.sub("", str(sec.get("name") or f"section_{idx}"))
            )
            labels.append(f"{raw_name} (#{idx + 1})")
            values.append(val)
            colors.append("#d62728" if val > HIGH_ENTROPY_THRESHOLD else "#1f77b4")

    if not values:
        return None

    fig = go.Figure(
        data=[
            go.Bar(
                x=labels,
                y=values,
                marker_color=colors,
                text=[f"{v:.2f}" for v in values],
                textposition="outside",
                name="Shannon Entropy",
            )
        ]
    )
    fig.add_hline(
        y=HIGH_ENTROPY_THRESHOLD,
        line_dash="dash",
        line_color="#d62728",
        annotation_text="High Entropy Threshold (7.0)",
        annotation_position="top left",
    )
    fig.update_layout(
        title="Section Shannon Entropy (bits/byte)",
        xaxis_title="Section",
        yaxis_title="Entropy (0 - 8)",
        yaxis_range=[0, 8.5],
        height=360,
        margin={"l": 40, "r": 20, "t": 45, "b": 40},
        showlegend=False,
    )
    return fig


def build_feature_vector_dataframe(feature_vector: dict[str, Any]) -> pd.DataFrame:
    """Build an ordered DataFrame for the pe-v1 numerical feature vector."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    for key in PE_V1_FEATURE_ORDER:
        if key in feature_vector:
            rows.append({"Feature": key, "Value": feature_vector[key]})
            seen.add(key)

    for key, value in feature_vector.items():
        if key not in seen:
            rows.append({"Feature": key, "Value": value})

    return pd.DataFrame(rows, columns=["Feature", "Value"])


def _render_prediction_banner(prediction: dict[str, Any]) -> None:
    status = str(prediction.get("status") or "not_evaluated")
    if status == "not_evaluated":
        st.info(
            "Ransomware Classification: Not Evaluated — No validated model is currently "
            "loaded. Static structural evidence alone does not establish ransomware "
            "identity or file safety."
        )
        return

    if status == "error":
        st.warning(
            "Ransomware Classification: Error — Model inference could not be completed, "
            "so no verdict or score is reported. Static structural analysis succeeded."
        )
        return

    if status == "complete":
        verdict = _sanitize_inline_code(prediction.get("verdict"), fallback="unknown")
        score = prediction.get("ransomware_score")
        model_version = _sanitize_inline_code(
            prediction.get("model_version"),
            fallback="unknown",
        )
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            score_text = f"{float(score):.4f}"
        else:
            score_text = "N/A"
        st.warning(
            f"Ransomware Classification (`{model_version}`): verdict=`{verdict}`, "
            f"score=`{score_text}`. Static prediction is not proof of file safety."
        )
        return

    st.info(
        f"Ransomware Classification: `{_sanitize_inline_code(status)}` — No verdict reported."
    )


def _render_header_summary(
    headers: dict[str, Any],
    feature_vector: dict[str, Any],
) -> None:
    st.markdown("**PE Header & Structural Summary**")
    c1, c2 = st.columns(2)
    with c1:
        st.metric("Architecture", str(headers.get("architecture") or "N/A"))
        st.metric("Entry Point RVA", format_hex(headers.get("entry_point_rva")))
        st.metric("Image Size", format_file_size(headers.get("image_size")))
        st.metric("Sections", str(headers.get("section_count", "N/A")))
    with c2:
        st.metric("Machine", format_hex(headers.get("machine")))
        st.metric("Headers Size", format_file_size(headers.get("headers_size")))
        st.metric("W+X Sections", str(feature_vector.get("wx_section_count", 0)))
        st.metric(
            "High Entropy (>7.0)",
            str(feature_vector.get("high_entropy_section_count", 0)),
        )

    st.caption(
        f"Subsystem: `{headers.get('subsystem', 'N/A')}` | "
        f"Timestamp: `{format_hex(headers.get('timestamp'))}` | "
        f"Imported DLLs: `{feature_vector.get('imported_dll_count', 0)}` | "
        f"Imported Functions: `{feature_vector.get('imported_function_count', 0)}`"
    )


def render_analysis_detail(
    analysis: dict[str, Any],
    *,
    image_bytes: bytes | None,
    image_error: str | None = None,
    key_prefix: str = "detail",
) -> None:
    """Render full static PE analysis evidence, visualization, and limitations."""
    sample = analysis.get("sample") or {}
    prediction = analysis.get("prediction") or {}
    headers = analysis.get("headers") or {}
    sections = analysis.get("sections") or []
    imports = analysis.get("imports") or []
    feature_vector = analysis.get("feature_vector") or {}
    limitations = analysis.get("limitations") or []

    safe_filename = escape_markdown(sanitize_display_text(sample.get("filename")))
    st.subheader(f"Analysis #{analysis.get('id', '?')} — {safe_filename}")

    if analysis.get("duplicate"):
        st.info(
            "Duplicate SHA-256 detected: this file matches a previously submitted sample "
            "identity, and a fresh analysis record was persisted."
        )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Architecture", str(sample.get("architecture") or "N/A"))
    m2.metric("File Size", format_file_size(sample.get("file_size")))
    duration = analysis.get("duration_ms")
    if isinstance(duration, (int, float)) and not isinstance(duration, bool):
        duration_text = f"{float(duration):.2f} ms"
    else:
        duration_text = "N/A"
    m3.metric("Duration", duration_text)
    m4.metric("Analysis Status", str(analysis.get("status") or "N/A"))

    st.caption(f"Created (UTC): `{analysis.get('created_at', 'N/A')}`")
    st.markdown("**SHA-256**")
    st.code(str(sample.get("sha256") or ""), language=None)

    _render_prediction_banner(prediction)

    left_col, right_col = st.columns([1, 2])
    with left_col:
        st.markdown("**Grayscale Binary Visualization (128×128)**")
        if image_bytes is not None:
            st.image(
                image_bytes,
                caption="Deterministic 256-col row-major binary representation",
                width=256,
            )
        elif image_error:
            st.warning(f"Derived image could not be loaded: {image_error}")
        else:
            st.info("Derived grayscale image is not available for this analysis.")

    with right_col:
        _render_header_summary(headers, feature_vector)

    tab_sections, tab_imports, tab_features = st.tabs(
        ["Sections & Entropy", "Imports", "Feature Vector (pe-v1)"]
    )

    with tab_sections:
        if not sections:
            st.info("No sections were reported for this PE file.")
        else:
            entropy_fig = build_entropy_chart(sections)
            if entropy_fig is not None:
                st.plotly_chart(entropy_fig, width="stretch")
            else:
                st.info("All sections are empty (0 raw bytes); entropy chart omitted.")
            sections_df = build_sections_dataframe(sections)
            st.dataframe(sections_df, width="stretch", hide_index=True)

    with tab_imports:
        if not imports:
            st.info("No normal import directory entries were found.")
        else:
            summary_df = build_import_category_summary(imports)
            st.markdown("**Import Category Summary (`pe-api-v1`)**")
            st.dataframe(summary_df, width="stretch", hide_index=True)

            filter_col, search_col = st.columns(2)
            with filter_col:
                selected_category = st.selectbox(
                    "Filter by Category",
                    options=("all", *IMPORT_CATEGORIES),
                    key=f"{key_prefix}_import_category",
                )
            with search_col:
                search_query = st.text_input(
                    "Search DLL or Function",
                    value="",
                    key=f"{key_prefix}_import_search",
                )

            imports_df = build_imports_dataframe(imports)
            if selected_category != "all":
                imports_df = imports_df[imports_df["Category"] == selected_category]
            cleaned_query = search_query.strip().lower()
            if cleaned_query:
                mask = imports_df["DLL"].str.lower().str.contains(
                    cleaned_query, regex=False
                ) | imports_df["Function"].str.lower().str.contains(cleaned_query, regex=False)
                imports_df = imports_df[mask]

            st.caption(f"Showing {len(imports_df)} of {len(imports)} imported functions.")
            if imports_df.empty:
                st.info("No imported functions match the current filter.")
            else:
                st.dataframe(imports_df, width="stretch", hide_index=True)

    with tab_features:
        schema_ver = analysis.get("feature_schema_version") or "pe-v1"
        st.caption(f"Feature Schema Version: `{schema_ver}` ({len(feature_vector)} features)")
        features_df = build_feature_vector_dataframe(feature_vector)
        st.dataframe(features_df, width="stretch", hide_index=True)

    if limitations:
        st.markdown("**Analysis Limitations**")
        for item in limitations:
            st.warning(str(item))
