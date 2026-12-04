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

from app.apk_analyzer import APKValidationError, AnalysisResult, load_feature_schema  # noqa: E402
from app.report_generator import generate_html_report, generate_pdf_report  # noqa: E402
from app.streamlit_app import _analyze_uploaded_bytes  # noqa: E402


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


def test_streamlit_home_renders_cleanly() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)

    assert not at.exception
    assert len(at.title) == 1
    assert "SpySense" in at.title[0].value
    assert len(at.warning) == 1
    assert "never executed" in at.warning[0].value.lower()


def test_streamlit_invalid_apk_upload_shows_error() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)
    at.get("file_uploader")[0].upload("invalid.apk", b"not-an-apk").run(timeout=15)

    assert not at.exception
    assert len(at.error) == 1
    assert "Invalid or malformed APK" in at.error[0].value


def test_streamlit_real_aegis_apk_full_dashboard_flow() -> None:
    aegis_apk = PROJECT_ROOT / "data" / "sample_apks" / "com.beemdevelopment.aegis_82.apk"
    if not aegis_apk.exists():
        pytest.skip("Aegis sample APK not present in data/sample_apks")

    at = AppTest.from_file(str(PROJECT_ROOT / "app" / "streamlit_app.py"))
    at.run(timeout=15)
    at.get("file_uploader")[0].upload(aegis_apk.name, aegis_apk.read_bytes()).run(timeout=30)

    assert not at.exception
    assert not at.error
    tab_labels = [t.label for t in at.tabs]
    assert tab_labels == ["APK Analysis", "Threat Assessment", "Security Insights", "Report"]
    metric_map = {m.label: m.value for m in at.metric}
    assert metric_map["Classification"] == "BENIGN"
    assert metric_map["Risk Category"] == "LOW"
    assert metric_map["Malware Probability Score"] == "4.00%"
    assert len(at.table) == 1
    assert len(at.dataframe) == 1
    dl_buttons = at.get("download_button")
    assert len(dl_buttons) == 2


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
