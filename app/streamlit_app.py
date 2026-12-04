"""SpySense — AI Mobile Security Threat Analyzer Streamlit Dashboard."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.apk_analyzer import (  # noqa: E402
    APKValidationError,
    AnalysisResult,
    analyze_apk,
    load_artifacts,
    split_permissions_by_schema,
)
from app.report_generator import generate_html_report, generate_pdf_report  # noqa: E402

MAX_UPLOAD_MB = 50
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024


@st.cache_resource
def _get_cached_artifacts():
    return load_artifacts()


def _analyze_uploaded_bytes(file_name: str, payload: bytes) -> AnalysisResult:
    """Persist uploaded bytes to an isolated temp file, analyze statically, and delete immediately."""
    safe_name = Path(file_name).name
    artifacts = _get_cached_artifacts()
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_apk = Path(tmp_dir) / safe_name
        tmp_apk.write_bytes(payload)
        return analyze_apk(tmp_apk, artifacts=artifacts)


def main() -> None:
    st.set_page_config(
        page_title="SpySense — Mobile Security Threat Analyzer",
        page_icon="🛡️",
        layout="wide",
    )

    # 1. Home
    st.title("🛡️ SpySense — AI Mobile Security Threat Analyzer")
    st.markdown(
        "Static Android APK security screening powered by a time-validated Random Forest "
        "model (149 manifest & container features) with MITRE ATT&CK Mobile risk insights."
    )
    st.warning(
        "**Static Analysis Only:** Uploaded `.apk` files are parsed statically using Androguard "
        "and are **never executed**. Maximum upload size: "
        f"{MAX_UPLOAD_MB} MB."
    )

    uploaded_file = st.file_uploader(
        "Upload an Android APK (.apk) for static analysis",
        type=["apk"],
        accept_multiple_files=False,
    )

    if uploaded_file is None:
        st.info("Upload an `.apk` file above to inspect its manifest, threat score, security insights, and downloadable report.")
        return

    payload = uploaded_file.getvalue()
    if len(payload) > MAX_UPLOAD_BYTES:
        st.error(
            f"Uploaded file exceeds the {MAX_UPLOAD_MB} MB size limit "
            f"({len(payload) / (1024 * 1024):.1f} MB). Please upload a smaller APK."
        )
        return

    with st.spinner("Running static manifest and container analysis..."):
        try:
            result = _analyze_uploaded_bytes(uploaded_file.name, payload)
            _, _, schema = _get_cached_artifacts()
        except APKValidationError as exc:
            st.error(f"Invalid or malformed APK: {exc}")
            return
        except Exception:
            st.error("Static analysis failed due to an unexpected parsing or model error.")
            return

    in_schema_perms, outside_schema_perms = split_permissions_by_schema(
        result.declared_permissions, schema
    )
    meta = result.metadata

    tab_analysis, tab_threat, tab_insights, tab_report = st.tabs(
        ["APK Analysis", "Threat Assessment", "Security Insights", "Report"]
    )

    # 2. APK Analysis
    with tab_analysis:
        st.subheader("APK Metadata & Manifest Summary")
        col1, col2, col3 = st.columns(3)
        col1.metric("File Name", os.path.basename(uploaded_file.name))
        col2.metric("Compressed Size (CFileSize)", f"{meta.get('CFileSize', 0):,} B")
        col3.metric("Files Inside APK", f"{meta.get('FilesInsideAPK', 0):,}")

        meta_table = pd.DataFrame(
            [
                ("Package Name", str(meta.get("package_name") or "N/A")),
                ("App Name", str(meta.get("app_name") or "N/A")),
                ("Version Name", str(meta.get("version_name") or "N/A")),
                ("Version Code", str(meta.get("version_code") or "N/A")),
                ("Min SDK", str(meta.get("min_sdk") or "N/A")),
                ("Target SDK", str(meta.get("target_sdk") or "N/A")),
                ("Uncompressed Size (UFileSize)", f"{(meta.get('UFileSize') or 0):,} bytes"),
                (
                    "Components (Activities / Services / Receivers)",
                    f"{meta.get('activities_count', 0)} / {meta.get('services_count', 0)} / {meta.get('receivers_count', 0)}",
                ),
            ],
            columns=["Property", "Observed Value"],
        )
        st.table(meta_table)

        st.markdown(
            f"**Declared Permissions Summary:** {len(result.declared_permissions)} total "
            f"({len(in_schema_perms)} matched to the 146-permission model schema, "
            f"{len(outside_schema_perms)} outside schema)."
        )
        with st.expander("View Declared Permissions"):
            st.write("**In-Schema Permissions:**", in_schema_perms or ["None"])
            st.write("**Outside-Schema Permissions (newer/custom):**", outside_schema_perms or ["None"])

    # 3. Threat Assessment
    with tab_threat:
        st.subheader("Machine-Learning Threat Assessment")
        c1, c2, c3 = st.columns(3)
        c1.metric("Classification", result.verdict)
        c2.metric("Malware Probability Score", f"{result.prob_malware:.2%}")
        c3.metric("Risk Category", result.risk_level)

        if result.unavailable_features:
            st.warning(
                f"{len(result.unavailable_features)} model features were unavailable during parsing "
                "and handled via the fitted training imputer."
            )

        st.info(
            "**Disclaimer:** This verdict is a machine-learning assessment based on static manifest "
            "permissions and APK container metrics (trained on KronoDroid 2008–2016 and validated on "
            "2017–2020 with 93.18% accuracy and 8.17% FPR). It is **not a security guarantee**."
        )

    # 4. Security Insights
    with tab_insights:
        st.subheader("Security Insights & MITRE ATT&CK Mobile Mappings")
        st.markdown(
            "Below, **Observed APK Properties** (permissions/sizes actually extracted from the manifest and ZIP) "
            "are separated from **Inferred Risks** (model feature importance and MITRE ATT&CK Mobile technique mappings)."
        )
        if result.reasons.empty:
            st.write("No active risk indicators detected within the 149-feature schema.")
        else:
            insights_df = result.reasons.rename(
                columns={
                    "Feature": "Observed Feature",
                    "Value": "Observed Value",
                    "Importance": "Model Importance",
                    "Explanation": "Inferred Risk Explanation",
                    "MITRE ATT&CK Mobile": "MITRE ATT&CK Mobile Mapping",
                }
            )
            st.dataframe(insights_df, use_container_width=True, hide_index=True)

    # 5. Report
    with tab_report:
        st.subheader("Downloadable Scan Reports")
        html_report = generate_html_report(result, schema)
        pdf_report = generate_pdf_report(result, schema)
        safe_pkg = (meta.get("package_name") or "apk_scan").replace(".", "_")
        dl_col1, dl_col2 = st.columns(2)
        dl_col1.download_button(
            label="Download HTML Scan Report",
            data=html_report.encode("utf-8"),
            file_name=f"spysense_report_{safe_pkg}.html",
            mime="text/html",
        )
        dl_col2.download_button(
            label="Download PDF Scan Report",
            data=pdf_report,
            file_name=f"spysense_report_{safe_pkg}.pdf",
            mime="application/pdf",
        )
        st.caption("Reports include observed APK metadata, prediction score, risk category, MITRE ATT&CK mappings, and limitations.")


if __name__ == "__main__":
    main()
