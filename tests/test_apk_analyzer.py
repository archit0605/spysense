"""Unit tests for the SpySense static APK analysis engine."""

from __future__ import annotations

import os
import sys
import zipfile
from pathlib import Path

import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.apk_analyzer import (  # noqa: E402
    APKValidationError,
    analyze_apk,
    extract_features,
    load_feature_schema,
)


class _StubAPK:
    """Safe synthetic Androguard APK stub for unit testing without executing APKs."""

    def __init__(
        self,
        *,
        valid: bool = True,
        package: str | None = "com.example.spysense.test",
        permissions: list[str] | None = None,
        raise_on_permissions: bool = False,
        manifest_xml: object = "<manifest/>",
    ) -> None:
        self._valid = valid
        self._package = package
        self._permissions = permissions if permissions is not None else []
        self._raise_on_permissions = raise_on_permissions
        self._manifest_xml = manifest_xml

    def is_valid_APK(self) -> bool:
        return self._valid

    def get_android_manifest_xml(self) -> object:
        return self._manifest_xml

    def get_package(self) -> str | None:
        return self._package

    def get_app_name(self) -> str:
        return "SpySenseTestApp"

    def get_androidversion_name(self) -> str:
        return "1.0.0"

    def get_androidversion_code(self) -> str:
        return "1"

    def get_min_sdk_version(self) -> str:
        return "21"

    def get_target_sdk_version(self) -> str:
        return "33"

    def get_activities(self) -> list[str]:
        return ["com.example.MainActivity"]

    def get_services(self) -> list[str]:
        return []

    def get_receivers(self) -> list[str]:
        return ["com.example.BootReceiver"]

    def get_permissions(self) -> list[str] | None:
        if self._raise_on_permissions:
            raise RuntimeError("Simulated manifest permission parse error")
        return self._permissions


def _build_synthetic_apk(
    path: Path,
    *,
    include_manifest: bool = True,
    manifest_bytes: bytes = b"synthetic-manifest-bytes",
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    entries = dict(extra_entries or {})
    if include_manifest:
        entries["AndroidManifest.xml"] = manifest_bytes
    entries.setdefault("classes.dex", b"dex\n035\x00" + b"A" * 512)
    entries.setdefault("resources.arsc", b"R" * 256)

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return path


def test_valid_apk_extraction_and_sizes(tmp_path: Path) -> None:
    apk_path = _build_synthetic_apk(tmp_path / "valid.apk")
    perms = [
        "android.permission.INTERNET",
        "android.permission.READ_PHONE_STATE",
        "android.permission.SEND_SMS",
    ]
    loader = lambda _p: _StubAPK(permissions=perms)  # noqa: E731

    result = extract_features(apk_path, apk_loader=loader)
    expected_features = load_feature_schema()

    assert list(result.features_df.columns) == expected_features
    assert result.features_df.shape == (1, 149)
    assert result.unavailable_features == {}
    assert result.metadata["package_name"] == "com.example.spysense.test"
    assert result.metadata["app_name"] == "SpySenseTestApp"

    row = result.features_df.iloc[0]
    assert row["INTERNET"] == 1
    assert row["READ_PHONE_STATE"] == 1
    assert row["SEND_SMS"] == 1
    assert row["CAMERA"] == 0

    assert row["CFileSize"] == os.path.getsize(apk_path)
    assert row["FilesInsideAPK"] == 3
    with zipfile.ZipFile(apk_path, "r") as zf:
        expected_uncompressed = sum(i.file_size for i in zf.infolist() if not i.is_dir())
    assert row["UFileSize"] == expected_uncompressed


def test_invalid_zip_and_missing_file_rejected(tmp_path: Path) -> None:
    bad_file = tmp_path / "not_a_zip.apk"
    bad_file.write_text("not a zip archive", encoding="utf-8")

    with pytest.raises(APKValidationError, match="Invalid ZIP/APK archive"):
        extract_features(bad_file)

    with pytest.raises(APKValidationError, match="APK file not found"):
        extract_features(tmp_path / "does_not_exist.apk")


def test_missing_manifest_rejected(tmp_path: Path) -> None:
    no_manifest = _build_synthetic_apk(tmp_path / "no_manifest.apk", include_manifest=False)

    with pytest.raises(APKValidationError, match="missing AndroidManifest.xml"):
        extract_features(no_manifest)


def test_malformed_manifest_rejected_by_androguard(tmp_path: Path) -> None:
    corrupt_apk = _build_synthetic_apk(tmp_path / "corrupt_manifest.apk", manifest_bytes=b"not-axml")

    with pytest.raises(APKValidationError):
        extract_features(corrupt_apk)


def test_invalid_apk_flag_or_missing_package_rejected(tmp_path: Path) -> None:
    apk_path = _build_synthetic_apk(tmp_path / "invalid_flag.apk")

    with pytest.raises(APKValidationError, match="malformed APK/manifest"):
        extract_features(apk_path, apk_loader=lambda _p: _StubAPK(valid=False))

    with pytest.raises(APKValidationError, match="missing package name"):
        extract_features(apk_path, apk_loader=lambda _p: _StubAPK(package=None))


def test_unavailable_permissions_not_silently_zeroed(tmp_path: Path) -> None:
    apk_path = _build_synthetic_apk(tmp_path / "perm_fail.apk")
    loader = lambda _p: _StubAPK(raise_on_permissions=True)  # noqa: E731

    result = extract_features(apk_path, apk_loader=loader)
    assert len(result.unavailable_features) == 146
    assert "CFileSize" not in result.unavailable_features
    assert np.isnan(result.features_df.iloc[0]["INTERNET"])
    assert np.isnan(result.features_df.iloc[0]["READ_PHONE_STATE"])


def test_end_to_end_model_prediction_integration(tmp_path: Path) -> None:
    apk_path = _build_synthetic_apk(tmp_path / "predict_test.apk")
    perms = [
        "android.permission.READ_PHONE_STATE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.SEND_SMS",
        "android.permission.INTERNET",
    ]
    loader = lambda _p: _StubAPK(permissions=perms)  # noqa: E731

    analysis = analyze_apk(apk_path, apk_loader=loader, top_k=5)

    assert analysis.verdict in {"BENIGN", "MALWARE"}
    assert 0.0 <= analysis.prob_malware <= 1.0
    assert analysis.risk_level in {"LOW", "MEDIUM", "HIGH"}
    assert analysis.features_df.shape == (1, 149)
    assert not analysis.reasons.empty
    assert set(analysis.reasons.columns) == {
        "Feature",
        "Value",
        "Importance",
        "Explanation",
        "MITRE ATT&CK Mobile",
    }
