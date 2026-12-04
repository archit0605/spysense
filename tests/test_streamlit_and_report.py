"""Unit and integration tests for SpySense HTML report generator and Streamlit dashboard."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.apk_analyzer import (  # noqa: E402
    APKValidationError,
    AnalysisResult,
    ExtractionResult,
    _risk_level,
    load_artifacts,
    load_feature_schema,
    score_extraction,
)
from app.report_generator import generate_html_report, generate_pdf_report  # noqa: E402
from app.ui_components import (  # noqa: E402
    RISK_HIGH_MIN,
    RISK_LOW_MAX,
    VERDICT_MALWARE_THRESHOLD,
    analyze_uploaded_bytes as _analyze_uploaded_bytes,
    classify_permission_risk,
    compute_sha256,
    extract_mitre_rows,
    summarize_feature_schema,
)


def test_generate_html_report_contents_and_no_path_leak() -> None:
    schema = load_feature_schema()
    result = AnalysisResult(
        verdict="BENIGN",
        prob_malware=0.04,
        risk_level="LOW",
        metadata={
            "file_name": "sample_app.apk",
            "package_name": "com.example.safeapp",
            "app_name": "SafeApp",
            "version_name": "1.2.3",
            "version_code": "12",
            "min_sdk": "23",
            "target_sdk": "34",
            "activities_count": 3,
            "services_count": 1,
            "receivers_count": 1,
            "CFileSize": 102400,
            "UFileSize": 204800,
            "FilesInsideAPK": 42,
        },
        features_df=pd.DataFrame([[0] * len(schema)], columns=schema),
        declared_permissions=["CAMERA", "POST_NOTIFICATIONS"],
        unavailable_features={},
        reasons=pd.DataFrame(
            [
                {
                    "Feature": "CAMERA",
                    "Value": 1.0,
                    "Importance": 0.015,
                    "Explanation": "Accesses device camera.",
                    "MITRE ATT&CK Mobile": "T1512 - Capture Camera",
                }
            ]
        ),
    )

    report = generate_html_report(result, schema)

    assert "SpySense" in report
    assert "Static Only (APK Never Executed)" in report
    assert "com.example.safeapp" in report
    assert "BENIGN" in report
    assert "0.0400" in report
    assert "LOW" in report
    assert "POST_NOTIFICATIONS" in report
    assert "T1512 - Capture Camera" in report
    assert "C:\\Users" not in report
    assert "spysense_agentic_ai" not in report


def test_generate_pdf_report_valid_pdf_bytes() -> None:
    schema = load_feature_schema()
    result = AnalysisResult(
        verdict="BENIGN",
        prob_malware=0.04,
        risk_level="LOW",
        metadata={
            "file_name": "sample_app.apk",
            "package_name": "com.example.safeapp",
            "app_name": "SafeApp",
            "version_name": "1.2.3",
            "version_code": "12",
            "min_sdk": "23",
            "target_sdk": "34",
            "activities_count": 3,
            "services_count": 1,
            "receivers_count": 1,
            "CFileSize": 102400,
            "UFileSize": 204800,
            "FilesInsideAPK": 42,
        },
        features_df=pd.DataFrame([[0] * len(schema)], columns=schema),
        declared_permissions=["CAMERA", "POST_NOTIFICATIONS"],
        unavailable_features={},
        reasons=pd.DataFrame(
            [
                {
                    "Feature": "CAMERA",
                    "Value": 1.0,
                    "Importance": 0.015,
                    "Explanation": "Accesses device camera.",
                    "MITRE ATT&CK Mobile": "T1512 - Capture Camera",
                }
            ]
        ),
    )

    pdf_bytes = generate_pdf_report(result, schema)
    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500
    assert b"C:\\Users" not in pdf_bytes
    assert b"spysense_agentic_ai" not in pdf_bytes


def test_ui_pure_helpers_and_thresholds() -> None:
    import hashlib
    import tomllib
    from app.ui_components import MAX_UPLOAD_MB, MAX_UPLOAD_BYTES

    cfg = tomllib.loads((PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert cfg["server"]["maxUploadSize"] == MAX_UPLOAD_MB
    assert MAX_UPLOAD_BYTES == MAX_UPLOAD_MB * 1024 * 1024

    assert compute_sha256(b"spysense") == hashlib.sha256(b"spysense").hexdigest()
    schema = load_feature_schema()
    counts = summarize_feature_schema(schema)
    assert counts["total"] == 149
    assert counts["permissions"] == 146
    assert counts["container"] == 3

    marker_flagged, _ = classify_permission_risk("SEND_SMS", True)
    marker_schema, _ = classify_permission_risk("NFC", True)
    marker_outside, _ = classify_permission_risk("POST_NOTIFICATIONS", False)
    assert marker_flagged == "Flagged indicator"
    assert marker_schema == "Model schema"
    assert marker_outside == "Outside schema"

    assert _risk_level(RISK_LOW_MAX - 0.0001) == "LOW"
    assert _risk_level(RISK_LOW_MAX) == "MEDIUM"
    assert _risk_level(RISK_HIGH_MIN - 0.0001) == "MEDIUM"
    assert _risk_level(RISK_HIGH_MIN) == "HIGH"
    assert VERDICT_MALWARE_THRESHOLD == 0.50

    mitre = extract_mitre_rows(
        pd.DataFrame(
            [
                {
                    "Feature": "RECEIVE_BOOT_COMPLETED",
                    "MITRE ATT&CK Mobile": "T1402 - Broadcast Receivers (Persistence)",
                    "Explanation": "Launches on boot.",
                }
            ]
        )
    )
    assert len(mitre) == 1
    assert mitre[0]["ID"] == "T1402"
    assert mitre[0]["Evidence"] == "RECEIVE_BOOT_COMPLETED"


def test_streamlit_home_renders_cleanly() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)

    assert not at.exception
    assert len(at.get("file_uploader")) == 1
    assert len(at.table) == 1

    # Verify empty states across all multipage routes
    for page_path in [
        "app_pages/apk_analysis.py",
        "app_pages/history.py",
        "app_pages/reports.py",
        "app_pages/methodology.py",
    ]:
        at.switch_page(page_path).run(timeout=15)
        assert not at.exception


def test_streamlit_invalid_apk_upload_shows_error() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)
    at.get("file_uploader")[0].upload("invalid.apk", b"not-an-apk").run(timeout=15)
    at.button(key="overview_analyze_btn").click().run(timeout=15)

    assert not at.exception
    assert len(at.error) == 1
    assert "Invalid or malformed APK" in at.error[0].value


def test_streamlit_real_aegis_apk_full_dashboard_flow() -> None:
    aegis_apk = PROJECT_ROOT / "data" / "sample_apks" / "com.beemdevelopment.aegis_82.apk"
    if not aegis_apk.exists():
        pytest.skip("Aegis sample APK not present in data/sample_apks")

    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)
    at.get("file_uploader")[0].upload(aegis_apk.name, aegis_apk.read_bytes()).run(timeout=15)
    at.button(key="overview_analyze_btn").click().run(timeout=30)

    assert not at.exception
    assert not at.error
    assert len(at.session_state["scan_history"]) == 1
    assert at.session_state["latest_result"].verdict == "BENIGN"
    assert round(at.session_state["latest_result"].prob_malware, 4) == 0.0400

    # Switch to APK Scanner page & test permission filter + search
    at.switch_page("app_pages/apk_analysis.py").run(timeout=15)
    assert not at.exception
    assert len(at.dataframe) == 1
    assert len(at.table) == 2
    at.segmented_control(key="scanner_tabs_perm_filter").set_value("Flagged").run(timeout=15)
    assert not at.exception
    at.segmented_control(key="scanner_tabs_perm_filter").set_value("Outside schema").run(timeout=15)
    assert not at.exception
    at.text_input(key="scanner_tabs_perm_search").set_value("DYNAMIC").run(timeout=15)
    assert not at.exception

    # Switch to Analysis history page
    at.switch_page("app_pages/history.py").run(timeout=15)
    assert not at.exception
    assert len(at.dataframe) == 1

    # Switch to Security reports page & check preview + HTML/PDF buttons
    at.switch_page("app_pages/reports.py").run(timeout=15)
    assert not at.exception
    assert len(at.table) == 1
    dl_buttons = at.get("download_button")
    assert len(dl_buttons) == 2

    # Switch to Methodology page
    at.switch_page("app_pages/methodology.py").run(timeout=15)
    assert not at.exception
    assert len(at.table) == 1


def test_analyze_uploaded_bytes_rejects_invalid_apk() -> None:
    with pytest.raises(APKValidationError):
        _analyze_uploaded_bytes("bad.apk", b"not-an-apk")


def test_analyze_uploaded_bytes_on_real_fdroid_apk_if_present() -> None:
    real_apks = sorted((PROJECT_ROOT / "data" / "sample_apks").glob("*.apk"))
    if not real_apks:
        pytest.skip("No real sample APKs in data/sample_apks")

    apk_path = real_apks[0]
    res = _analyze_uploaded_bytes(apk_path.name, apk_path.read_bytes())
    assert res.features_df.shape == (1, 149)
    assert res.verdict in {"BENIGN", "MALWARE"}
    assert res.unavailable_features == {}
    pdf_bytes = generate_pdf_report(res, load_feature_schema())
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500


def test_malware_high_and_medium_risk_presentation_and_reports() -> None:
    artifacts = load_artifacts()
    _, _, schema = artifacts

    # Construct a feature vector using known high-risk malware permissions from KronoDroid
    high_risk_perms = {
        "READ_PHONE_STATE",
        "SEND_SMS",
        "RECEIVE_SMS",
        "READ_SMS",
        "RECEIVE_BOOT_COMPLETED",
        "ACCESS_WIFI_STATE",
        "WRITE_EXTERNAL_STORAGE",
        "INTERNET",
        "WAKE_LOCK",
    }
    row = {
        feat: (1 if feat in high_risk_perms else 0)
        for feat in schema
    }
    row["CFileSize"] = 180000
    row["UFileSize"] = 320000
    row["FilesInsideAPK"] = 32

    extraction = ExtractionResult(
        features_df=pd.DataFrame([row], columns=schema),
        metadata={
            "file_name": "synthetic_malware_vector.apk",
            "package_name": "com.test.highrisk",
            "app_name": "HighRiskVector",
            "version_name": "1.0",
            "version_code": "1",
            "min_sdk": "19",
            "target_sdk": "26",
            "activities_count": 2,
            "services_count": 2,
            "receivers_count": 2,
            "CFileSize": 180000,
            "UFileSize": 320000,
            "FilesInsideAPK": 32,
        },
        declared_permissions=sorted(high_risk_perms),
        unavailable_features={},
    )
    res = score_extraction(extraction, artifacts)
    assert res.verdict == "MALWARE"
    assert res.risk_level in {"MEDIUM", "HIGH"}
    assert "T1582 - SMS Control" in set(res.reasons["MITRE ATT&CK Mobile"])

    html = generate_html_report(res, schema)
    pdf = generate_pdf_report(res, schema)
    assert "MALWARE" in html
    assert "T1582 - SMS Control" in html
    assert pdf.startswith(b"%PDF-")

    # Verify Streamlit APK analysis & Reports pages render this MALWARE result cleanly
    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)
    at.session_state["latest_result"] = res
    at.session_state["latest_timestamp"] = "2026-12-04 13:00:00 UTC"
    at.session_state["scan_history"] = [
        {
            "Timestamp (UTC)": "2026-12-04 13:00:00 UTC",
            "File Name": "synthetic_malware_vector.apk",
            "Package Name": "com.test.highrisk",
            "Verdict": res.verdict,
            "Malware Score": round(res.prob_malware, 4),
            "Risk": res.risk_level,
        }
    ]
    at.session_state["scan_records"] = [{"timestamp": "2026-12-04 13:00:00 UTC", "result": res}]
    at.switch_page("app_pages/apk_analysis.py").run(timeout=15)
    assert not at.exception
    at.switch_page("app_pages/reports.py").run(timeout=15)
    assert not at.exception
    assert len(at.get("download_button")) == 2
