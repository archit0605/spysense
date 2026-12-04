"""SpySense APK Scanner & Security Assessment page."""

from __future__ import annotations

import streamlit as st

from app.design_system import hairline_rule, section_label
from app.ui_components import (
    get_cached_artifacts,
    render_analysis_details,
    render_upload_scanner,
    render_verdict_section,
)

st.caption(
    "Static Android package inspection: manifest parsing, 149-feature alignment, Random Forest scoring, and MITRE ATT&CK Mobile mapping."
)

_, _, schema = get_cached_artifacts()
latest = st.session_state["latest_result"]

if latest is None:
    section_label("00", "Upload & scan APK")
    render_upload_scanner(key_prefix="scanner")
    hairline_rule()
    st.caption("No APK has been analysed yet. Select a `.apk` file above and click **Scan APK** to view the assessment.")
else:
    with st.expander("Scan another APK", expanded=False):
        render_upload_scanner(key_prefix="scanner")

    latest = st.session_state["latest_result"]
    render_verdict_section(
        latest,
        sha256=st.session_state["latest_sha256"],
        timestamp=st.session_state["latest_timestamp"],
    )
    render_analysis_details(
        latest,
        schema,
        sha256=st.session_state["latest_sha256"],
        key_prefix="scanner_tabs",
    )
