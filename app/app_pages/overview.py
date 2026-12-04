"""SpySense Overview page — asymmetric editorial hero, pipeline diagram, and schema summary."""

from __future__ import annotations

import streamlit as st

from app.design_system import hairline_rule, pipeline_diagram_html, section_label
from app.ui_components import (
    get_cached_artifacts,
    render_upload_scanner,
    render_verdict_section,
    summarize_feature_schema,
)

_, _, schema = get_cached_artifacts()
schema_counts = summarize_feature_schema(schema)

# Asymmetric 12-column-proportioned hero: editorial statement (7) + integrated upload/scan (5)
hero_left, hero_right = st.columns([7, 5], gap="large", vertical_alignment="top")

with hero_left:
    st.html(
        '<div class="ss-label">SpySense &middot; Independent Static Security Lab</div>'
        '<h1 class="ss-hero-title">AI-Powered Mobile Security Threat Analyzer</h1>'
        '<p class="ss-hero-lead">'
        'Analyze Android applications, identify suspicious indicators, and understand mobile security '
        'risks through machine-learning-based static analysis.'
        '</p>'
        '<div class="ss-meta-line">'
        f'<span class="ss-meta-chip">{schema_counts["total"]} STATIC FEATURES</span>'
        '<span class="ss-meta-chip">KRONODROID TEMPORAL BASELINE</span>'
        '<span class="ss-meta-chip">ZERO APK EXECUTION</span>'
        '</div>'
    )

with hero_right:
    section_label("00", "Upload & scan APK")
    render_upload_scanner(key_prefix="overview")

hairline_rule()

# 01. Diagrammatic view of the static-analysis pipeline
section_label("01", "Static analysis pipeline")
st.html(pipeline_diagram_html(schema_counts["total"]))

# 02. Real schema-derived feature group breakdown + optional session result
col_schema, col_recent = st.columns([5, 7], gap="large")

with col_schema:
    section_label("02", f"Model feature groups ({schema_counts['total']} total)")
    st.table(
        {
            "Manifest permissions (binary)": f"{schema_counts['permissions']} features",
            "APK container & file sizes": f"{schema_counts['container']} features (`CFileSize`, `UFileSize`, `FilesInsideAPK`)",
            "Intent / component counts (in model)": f"{schema_counts['intent_component_in_model']} features (excluded for reproducibility; extracted as metadata)",
        },
        border="horizontal",
        width="stretch",
        alt="Feature counts derived dynamically from the 149-feature deployment schema",
    )

with col_recent:
    section_label("03", "Latest session assessment")
    latest = st.session_state["latest_result"]
    if latest is None:
        st.caption("No APK has been analysed yet in this session. Upload an `.apk` package above to run a static scan.")
    else:
        render_verdict_section(
            latest,
            sha256=st.session_state["latest_sha256"],
            timestamp=st.session_state["latest_timestamp"],
        )
        with st.container(horizontal=True):
            st.page_link("app_pages/apk_analysis.py", label="Inspect full APK Scanner results", icon=":material/arrow_forward:")
            st.page_link("app_pages/reports.py", label="Open Security Reports", icon=":material/description:")
