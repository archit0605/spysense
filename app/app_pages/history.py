"""SpySense Analysis History page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.design_system import hairline_rule, section_label

st.caption("Session-scoped ledger of Android packages analyzed during the current browser session.")
hairline_rule(tight=True)

history = st.session_state["scan_history"]
records = st.session_state["scan_records"]

if not history:
    section_label("01", "Session ledger")
    st.caption("No APK has been analysed yet in this session. Scans completed on Overview or APK Scanner appear here.")
    st.page_link("app_pages/apk_analysis.py", label="Open APK Scanner", icon=":material/arrow_forward:")
else:
    section_label("01", f"Session ledger ({len(history)} scan(s))")
    ordered_cols = [
        c
        for c in ["Package Name", "Verdict", "Malware Score", "Risk", "File Name", "SHA-256", "Timestamp (UTC)"]
        if c in history[0]
    ]
    st.dataframe(
        pd.DataFrame(history)[ordered_cols],
        width="stretch",
        hide_index=True,
        column_config={
            "Package Name": st.column_config.TextColumn("Package Name"),
            "Verdict": st.column_config.TextColumn("Verdict", width="small"),
            "Malware Score": st.column_config.NumberColumn("Score", format="%.4f", width="small"),
            "Risk": st.column_config.TextColumn("Risk", width="small"),
            "File Name": st.column_config.TextColumn("File Name"),
            "SHA-256": st.column_config.TextColumn("SHA-256", width="small"),
            "Timestamp (UTC)": st.column_config.TextColumn("Timestamp (UTC)"),
        },
        alt="Session scan history showing package name, verdict, score, risk, filename, SHA-256 prefix, and timestamp",
    )

    if len(records) > 1:
        hairline_rule(tight=True)
        section_label("02", "Load historical assessment")
        options = [
            f"{i + 1}. {r['result'].metadata.get('package_name')} ({r['result'].verdict}, {r['timestamp']})"
            for i, r in enumerate(records)
        ]
        with st.container(horizontal=True, vertical_alignment="bottom"):
            chosen = st.selectbox("Select scan", options, key="history_select")
            idx = options.index(chosen)
            if st.button("Set as active scan", type="primary", key="history_activate_btn"):
                st.session_state["latest_result"] = records[idx]["result"]
                st.session_state["latest_sha256"] = records[idx]["sha256"]
                st.session_state["latest_timestamp"] = records[idx]["timestamp"]
                st.toast("Active scan updated", icon=":material/check_circle:")
