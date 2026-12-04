"""SpySense Security Reports page — formal assessment document preview & export."""

from __future__ import annotations

import streamlit as st

from app.apk_analyzer import split_permissions_by_schema
from app.design_system import hairline_rule, kv_grid_html, section_label
from app.report_generator import generate_html_report, generate_pdf_report
from app.ui_components import extract_mitre_rows, get_cached_artifacts, render_verdict_section

st.caption("Standalone static security assessment dossier in PDF and print-ready HTML formats.")
hairline_rule(tight=True)

_, _, schema = get_cached_artifacts()
records = st.session_state["scan_records"]
latest = st.session_state["latest_result"]
latest_sha = st.session_state["latest_sha256"]
latest_ts = st.session_state["latest_timestamp"]

if latest is None:
    section_label("01", "Report status")
    st.caption("No APK has been analysed yet. Scan an APK first to preview and export a security assessment report.")
    st.page_link("app_pages/apk_analysis.py", label="Open APK Scanner", icon=":material/arrow_forward:")
else:
    selected_result = latest
    selected_sha = latest_sha
    selected_ts = latest_ts
    if len(records) > 1:
        labels = [
            f"{r['result'].metadata.get('package_name')} — {r['result'].verdict} ({r['timestamp']})"
            for r in records
        ]
        picked = st.selectbox("Select session scan to export", labels, key="report_scan_select")
        rec = records[labels.index(picked)]
        selected_result = rec["result"]
        selected_sha = rec["sha256"]
        selected_ts = rec["timestamp"]

    meta = selected_result.metadata
    in_schema_perms, outside_schema_perms = split_permissions_by_schema(
        selected_result.declared_permissions, schema
    )
    safe_pkg = str(meta.get("package_name") or "apk_scan").replace(".", "_")
    html_report = generate_html_report(selected_result, schema)
    pdf_report = generate_pdf_report(selected_result, schema)

    act_left, act_right = st.columns([3, 2], vertical_alignment="center")
    with act_left:
        section_label("01", f"Security dossier · {meta.get('package_name') or 'N/A'}")
    with act_right:
        with st.container(horizontal=True):
            st.download_button(
                label="Download PDF",
                data=pdf_report,
                file_name=f"spysense_report_{safe_pkg}.pdf",
                mime="application/pdf",
                type="primary",
                width="stretch",
                key="dl_pdf_btn",
            )
            st.download_button(
                label="Download HTML",
                data=html_report.encode("utf-8"),
                file_name=f"spysense_report_{safe_pkg}.html",
                mime="text/html",
                width="stretch",
                key="dl_html_btn",
            )

    render_verdict_section(selected_result, sha256=selected_sha, timestamp=selected_ts)

    section_label("02", "Document metadata & permission summary")
    st.html(
        kv_grid_html(
            [
                ("File name", str(meta.get("file_name") or "N/A")),
                ("Package & version", f"{meta.get('package_name') or 'N/A'} ({meta.get('version_name') or 'N/A'})"),
                ("Declared permissions", f"{len(selected_result.declared_permissions)} total ({len(in_schema_perms)} in schema, {len(outside_schema_perms)} outside)"),
                ("Model feature coverage", f"{len(schema) - len(selected_result.unavailable_features)} / {len(schema)} extracted"),
            ]
        )
    )

    section_label("03", "Included insights & MITRE ATT&CK Mobile")
    mitre_rows = extract_mitre_rows(selected_result.reasons)
    if not selected_result.reasons.empty:
        import pandas as pd

        preview_rows = [
            {
                "Feature": str(r["Feature"]),
                "Value": f"{r['Value']:g}",
                "RF Weight": f"{float(r['Importance']):.4f}",
                "Explanation": str(r["Explanation"]),
                "MITRE ATT&CK Mobile": str(r["MITRE ATT&CK Mobile"]),
            }
            for _, r in selected_result.reasons.iterrows()
        ]
        st.table(
            pd.DataFrame(preview_rows),
            border="horizontal",
            width="stretch",
            alt="Preview of active feature insights and MITRE ATT&CK Mobile mappings included in exported reports",
        )
    else:
        st.caption("No active risk indicators found within the 149-feature schema.")

    hairline_rule(tight=True)
    st.caption(
        f"Export integrity: No server filesystem paths are embedded. {len(mitre_rows)} MITRE mapping(s) included. "
        "Predictions are probabilistic ML assessments based on static manifest and container metrics, not security guarantees."
    )
