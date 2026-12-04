"""Reusable UI components, pure-Python schema/risk helpers, and session state for SpySense."""

from __future__ import annotations

import hashlib
import html
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.apk_analyzer import (  # noqa: E402
    APKValidationError,
    AnalysisResult,
    CONTAINER_FEATURES,
    RISK_KNOWLEDGE_BASE,
    analyze_apk,
    extract_features,
    load_artifacts,
    score_extraction,
    split_permissions_by_schema,
    validate_and_parse_apk,
)
from app.design_system import (  # noqa: E402
    hairline_rule,
    kv_grid_html,
    score_gauge_html,
    section_label,
)

MAX_UPLOAD_MB = 50
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

# Threshold constants matching app/apk_analyzer.py (_risk_level & score_extraction)
RISK_LOW_MAX = 0.40
VERDICT_MALWARE_THRESHOLD = 0.50
RISK_HIGH_MIN = 0.75


def compute_sha256(payload: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of uploaded APK bytes."""
    return hashlib.sha256(payload).hexdigest()


def summarize_feature_schema(schema: Iterable[str]) -> dict[str, int]:
    """Compute real feature-group counts directly from the loaded model schema."""
    features = list(schema)
    container_set = set(CONTAINER_FEATURES)
    container_count = sum(1 for feat in features if feat in container_set)
    permission_count = len(features) - container_count
    return {
        "total": len(features),
        "permissions": permission_count,
        "container": container_count,
        "intent_component_in_model": 0,
    }


def classify_permission_risk(permission: str, in_schema: bool) -> tuple[str, str]:
    """Return (risk_marker, explanation) for a declared permission from RISK_KNOWLEDGE_BASE."""
    kb = RISK_KNOWLEDGE_BASE.get(permission)
    if kb is not None:
        return "Flagged indicator", kb["reason"]
    if in_schema:
        return "Model schema", "Tracked binary permission in the 146-permission training schema."
    return "Outside schema", "Declared in manifest; post-2016 or custom permission not scored by the model."


def extract_mitre_rows(reasons_df: pd.DataFrame) -> list[dict[str, str]]:
    """Build structured MITRE ATT&CK Mobile rows from active AnalysisResult.reasons."""
    if reasons_df is None or reasons_df.empty:
        return []
    rows: list[dict[str, str]] = []
    for _, r in reasons_df.iterrows():
        raw = str(r.get("MITRE ATT&CK Mobile") or "")
        if " - " not in raw:
            continue
        tid, rest = raw.split(" - ", 1)
        if "/" in rest:
            technique, tactic_note = [part.strip() for part in rest.split("/", 1)]
        else:
            technique, tactic_note = rest.strip(), "Mobile"
        rows.append(
            {
                "ID": tid.strip(),
                "Tactic / Scope": tactic_note,
                "Technique": technique,
                "Evidence": str(r.get("Feature") or ""),
                "Security Context": str(r.get("Explanation") or ""),
            }
        )
    return rows


@st.cache_resource(show_spinner=False)
def get_cached_artifacts():
    """Load and cache the trained RF model, median imputer, and 149-feature schema."""
    return load_artifacts()


def analyze_uploaded_bytes(file_name: str, payload: bytes) -> AnalysisResult:
    """Persist uploaded bytes to an isolated temp file, analyze statically, and delete immediately."""
    safe_name = Path(file_name).name
    artifacts = get_cached_artifacts()
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_apk = Path(tmp_dir) / safe_name
        tmp_apk.write_bytes(payload)
        return analyze_apk(tmp_apk, artifacts=artifacts)


@st.cache_data(max_entries=8, show_spinner=False)
def _prevalidate_apk_bytes(file_name: str, sha256: str, payload: bytes) -> tuple[bool, str]:
    """Run real Androguard/ZIP validation on selected APK bytes without executing anything."""
    _ = sha256
    safe_name = Path(file_name).name
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_apk = Path(tmp_dir) / safe_name
        tmp_apk.write_bytes(payload)
        try:
            _, meta, _ = validate_and_parse_apk(tmp_apk)
            return True, f"Valid APK ({meta.get('package_name')})"
        except APKValidationError as exc:
            return False, str(exc)


def init_session_state() -> None:
    """Initialize per-session state keys shared across all SpySense pages."""
    if "latest_result" not in st.session_state:
        st.session_state["latest_result"] = None
    if "latest_sha256" not in st.session_state:
        st.session_state["latest_sha256"] = None
    if "latest_timestamp" not in st.session_state:
        st.session_state["latest_timestamp"] = None
    if "scan_history" not in st.session_state:
        st.session_state["scan_history"] = []
    if "scan_records" not in st.session_state:
        st.session_state["scan_records"] = []


def record_scan(result: AnalysisResult, sha256: str) -> None:
    """Store an analysis result in session history without persisting uploaded APK bytes."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    st.session_state["latest_result"] = result
    st.session_state["latest_sha256"] = sha256
    st.session_state["latest_timestamp"] = ts
    meta = result.metadata
    summary = {
        "Timestamp (UTC)": ts,
        "File Name": str(meta.get("file_name") or "N/A"),
        "Package Name": str(meta.get("package_name") or "N/A"),
        "SHA-256": f"{sha256[:12]}…",
        "Verdict": result.verdict,
        "Malware Score": round(result.prob_malware, 4),
        "Risk": result.risk_level,
    }
    st.session_state["scan_history"].insert(0, summary)
    st.session_state["scan_records"].insert(0, {"timestamp": ts, "sha256": sha256, "result": result})


def run_staged_analysis(file_name: str, payload: bytes) -> AnalysisResult:
    """Execute static APK extraction and scoring with stage-by-stage status feedback."""
    safe_name = Path(file_name).name
    artifacts = get_cached_artifacts()
    _, _, feature_names = artifacts

    with st.status("Running static APK pipeline...", expanded=True) as status:
        st.write("01 / Validating ZIP container and parsing AndroidManifest.xml via Androguard...")
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_apk = Path(tmp_dir) / safe_name
            tmp_apk.write_bytes(payload)
            extraction = extract_features(tmp_apk, feature_names=feature_names)

        unavail_count = len(extraction.unavailable_features)
        st.write(
            f"02 / Aligned {len(feature_names)}-feature vector "
            f"({len(feature_names) - unavail_count}/{len(feature_names)} extracted, "
            f"{len(extraction.declared_permissions)} permissions observed)."
        )

        st.write("03 / Imputing unavailable entries and scoring with Random Forest...")
        result = score_extraction(extraction, artifacts)
        status.update(label="Static scan complete", state="complete", expanded=False)

    return result


def render_upload_scanner(key_prefix: str) -> bool:
    """Render the drop zone, file metadata/SHA-256 strip, and Scan APK button."""
    uploaded_file = st.file_uploader(
        "Drop an Android APK (.apk) or browse",
        type=["apk"],
        accept_multiple_files=False,
        key=f"{key_prefix}_uploader",
        help=f"Maximum {MAX_UPLOAD_MB} MB. Files are parsed statically and never executed.",
    )

    if uploaded_file is None:
        return False

    payload = uploaded_file.getvalue()
    size_mb = len(payload) / (1024 * 1024)
    file_name = os.path.basename(uploaded_file.name)

    if len(payload) > MAX_UPLOAD_BYTES:
        st.error(
            f"File `{file_name}` ({size_mb:.1f} MB) exceeds the {MAX_UPLOAD_MB} MB upload limit.",
            icon=":material/error:",
        )
        return False

    sha256 = compute_sha256(payload)
    is_valid, validation_msg = _prevalidate_apk_bytes(file_name, sha256, payload)
    status_color = "var(--ss-benign)" if is_valid else "var(--ss-malware)"

    st.html(
        f'<div class="ss-file-strip">'
        f'  <div class="ss-file-strip-grid">'
        f'    <div><span class="ss-file-strip-k">File</span><span class="ss-file-strip-v">{html.escape(file_name)}</span></div>'
        f'    <div><span class="ss-file-strip-k">Size</span><span class="ss-file-strip-v">{len(payload):,} B ({size_mb:.2f} MB)</span></div>'
        f'    <div class="ss-file-strip-span"><span class="ss-file-strip-k">APK Validation</span><span class="ss-file-strip-v" style="color:{status_color};">{html.escape(validation_msg)}</span></div>'
        f'    <div class="ss-file-strip-span"><span class="ss-file-strip-k">SHA-256</span><span class="ss-file-strip-v">{sha256}</span></div>'
        f'  </div>'
        f'</div>'
    )

    if st.button(
        "Scan APK",
        type="primary",
        width="stretch",
        key=f"{key_prefix}_analyze_btn",
    ):
        try:
            result = run_staged_analysis(file_name, payload)
            record_scan(result, sha256)
            st.session_state["just_scanned"] = True
            st.rerun()
            return True
        except APKValidationError as exc:
            st.error(f"Invalid or malformed APK: {exc}", icon=":material/error:")
        except Exception:
            st.error(
                "Static analysis failed due to an unexpected parsing or model error.",
                icon=":material/error:",
            )
    return False


def render_verdict_section(
    result: AnalysisResult,
    *,
    sha256: str | None = None,
    timestamp: str | None = None,
) -> None:
    """Render the verdict, malware score threshold gauge, and risk classification."""
    meta = result.metadata
    ver_str = f"v{meta.get('version_name') or 'N/A'} (code {meta.get('version_code') or 'N/A'})"
    st.html(
        score_gauge_html(
            result.prob_malware,
            result.verdict,
            result.risk_level,
            package_name=str(meta.get("package_name") or "N/A"),
            app_name=str(meta.get("app_name") or meta.get("package_name") or "APK assessment"),
            version_str=ver_str,
            timestamp=timestamp,
            low_max=RISK_LOW_MAX,
            verdict_cutoff=VERDICT_MALWARE_THRESHOLD,
            high_min=RISK_HIGH_MIN,
        )
    )
    if sha256:
        st.caption(f"SHA-256: `{sha256}` · Probabilistic ML score, not a security guarantee.")
    else:
        st.caption("Probabilistic ML score based on static manifest permissions and container metrics, not a security guarantee.")

    if result.unavailable_features:
        st.warning(
            f"{len(result.unavailable_features)} model features could not be extracted and were "
            "handled explicitly via the fitted training median imputer.",
            icon=":material/warning:",
        )


def render_analysis_details(result: AnalysisResult, schema: list[str], *, sha256: str | None = None, key_prefix: str = "res") -> None:
    """Render structured sections 01–04 below the verdict without nested card boxes."""
    meta = result.metadata
    in_schema_perms, outside_schema_perms = split_permissions_by_schema(
        result.declared_permissions, schema
    )
    in_schema_set = set(in_schema_perms)

    # 01. APK Metadata
    section_label("01", "APK metadata & container metrics")
    kv_items = [
        ("Package name", str(meta.get("package_name") or "N/A")),
        ("App name", str(meta.get("app_name") or "N/A")),
        ("Version", f"{meta.get('version_name') or 'N/A'} (code {meta.get('version_code') or 'N/A'})"),
        ("Min / target SDK", f"{meta.get('min_sdk') or 'N/A'} / {meta.get('target_sdk') or 'N/A'}"),
        ("Compressed size (CFileSize)", f"{(meta.get('CFileSize') or 0):,} bytes"),
        ("Uncompressed size (UFileSize)", f"{(meta.get('UFileSize') or 0):,} bytes"),
        ("Files inside APK", f"{(meta.get('FilesInsideAPK') or 0):,}"),
        ("Components (Act / Svc / Rcv)", f"{meta.get('activities_count', 0)} / {meta.get('services_count', 0)} / {meta.get('receivers_count', 0)}"),
        ("Model feature availability", f"{len(schema) - len(result.unavailable_features)} / {len(schema)} extracted"),
        ("SHA-256", sha256 or "N/A"),
    ]
    st.html(kv_grid_html(kv_items))

    # 02. Permission Intelligence
    section_label("02", f"Permission intelligence ({len(result.declared_permissions)} declared)")
    if not result.declared_permissions:
        st.caption("No permissions declared in AndroidManifest.xml.")
    else:
        f_col1, f_col2 = st.columns([2, 3], vertical_alignment="bottom")
        with f_col1:
            perm_filter = st.segmented_control(
                "Filter permissions",
                ["All", "Flagged", "In schema", "Outside schema"],
                default="All",
                key=f"{key_prefix}_perm_filter",
            )
        with f_col2:
            perm_query = st.text_input(
                "Search permissions",
                placeholder="Search permission identifier (e.g. BOOT, CAMERA, SMS)...",
                key=f"{key_prefix}_perm_search",
            ).strip().upper()

        perm_rows = []
        for p in sorted(result.declared_permissions):
            in_model = p in in_schema_set
            marker, note = classify_permission_risk(p, in_model)
            if perm_filter == "Flagged" and marker != "Flagged indicator":
                continue
            if perm_filter == "In schema" and not in_model:
                continue
            if perm_filter == "Outside schema" and in_model:
                continue
            if perm_query and perm_query not in p.upper():
                continue
            perm_rows.append(
                {
                    "Permission": p,
                    "Marker": marker,
                    "Schema": "In 146-perm schema" if in_model else "Outside schema",
                    "Security Context": note,
                }
            )

        st.caption(
            f"Showing {len(perm_rows)} of {len(result.declared_permissions)} declared permissions "
            f"({len(in_schema_perms)} in model schema, {len(outside_schema_perms)} outside schema)."
        )
        if perm_rows:
            st.dataframe(
                pd.DataFrame(perm_rows),
                width="stretch",
                hide_index=True,
                column_config={
                    "Permission": st.column_config.TextColumn("Permission", width="large"),
                    "Marker": st.column_config.TextColumn("Risk Marker", width="small"),
                    "Schema": st.column_config.TextColumn("Schema Coverage", width="small"),
                    "Security Context": st.column_config.TextColumn("Security Context", width="large"),
                },
                alt="Sorted and filterable list of declared APK permissions with risk markers",
            )
        else:
            st.caption("No declared permissions match the active filter.")

    hairline_rule()

    # 03. Feature Insights & 04. MITRE ATT&CK Mobile
    col_feat, col_mitre = st.columns([5, 7], gap="large")
    with col_feat:
        section_label("03", "Feature insights (Global RF importance)")
        st.caption(
            "Active features in this APK ranked by corpus-wide Random Forest Gini weight "
            "(not a per-APK SHAP contribution)."
        )
        if result.reasons.empty:
            st.caption("No active risk indicators detected within the 149-feature schema.")
        else:
            ml_rows = [
                {
                    "Observed Feature": str(r["Feature"]),
                    "Value": f"{r['Value']:g}",
                    "RF Weight": f"{float(r['Importance']):.4f}",
                }
                for _, r in result.reasons.iterrows()
            ]
            st.table(
                pd.DataFrame(ml_rows),
                border="horizontal",
                width="stretch",
                alt="Top active static features ranked by global Random Forest feature importance",
            )

    with col_mitre:
        section_label("04", "MITRE ATT&CK Mobile mappings")
        mitre_rows = extract_mitre_rows(result.reasons)
        if not mitre_rows:
            st.caption("No tracked MITRE ATT&CK Mobile techniques triggered by top active indicators.")
        else:
            st.caption("Techniques inferred from observed manifest permissions in this APK.")
            st.table(
                pd.DataFrame(mitre_rows)[["ID", "Tactic / Scope", "Technique", "Evidence"]],
                border="horizontal",
                width="stretch",
                alt="Mapped MITRE ATT&CK Mobile techniques with observed APK permission evidence",
            )

    with st.expander("05 · Analysis limitations & disclaimer"):
        st.markdown(
            "- **Static scope:** Inspects `AndroidManifest.xml` permissions and ZIP archive metrics only; DEX bytecode, native `.so` libraries, and runtime syscalls are never executed or analyzed.\n"
            "- **Dataset window:** Trained on KronoDroid static apps (`2008–2016`) and temporally validated on `2017–2020` (`93.18%` accuracy, `8.17%` FPR).\n"
            f"- **Unscored permissions:** `{len(outside_schema_perms)}` declared permission(s) fall outside the 146-permission model schema and are listed for analyst context only.\n"
            "- **Disclaimer:** Machine-learning verdicts are probabilistic risk assessments, not definitive malware determinations."
        )
