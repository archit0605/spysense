"""Static Android APK analysis engine for SpySense."""

from __future__ import annotations

import json
import os
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import joblib
import numpy as np
import pandas as pd
from androguard.core.apk import APK
from loguru import logger

logger.disable("androguard")


CONTAINER_FEATURES = ("CFileSize", "UFileSize", "FilesInsideAPK")

RISK_KNOWLEDGE_BASE: dict[str, dict[str, str]] = {
    "READ_PHONE_STATE": {
        "reason": "Reads device identifiers (IMEI/IMSI, phone number, carrier state).",
        "mitre": "T1422 - System Network Configuration Discovery / Device Info Collection",
    },
    "SEND_SMS": {
        "reason": "Can send SMS messages silently, risking premium-rate fraud or spam propagation.",
        "mitre": "T1582 - SMS Control",
    },
    "RECEIVE_SMS": {
        "reason": "Intercepts incoming SMS messages, commonly used to steal 2FA/OTP codes.",
        "mitre": "T1412 - Capture SMS Messages",
    },
    "READ_SMS": {
        "reason": "Reads stored SMS messages and verification codes on the device.",
        "mitre": "T1412 - Capture SMS Messages",
    },
    "RECEIVE_BOOT_COMPLETED": {
        "reason": "Automatically launches background services when the device boots.",
        "mitre": "T1402 - Broadcast Receivers (Persistence)",
    },
    "ACCESS_WIFI_STATE": {
        "reason": "Queries Wi-Fi connection status and network details.",
        "mitre": "T1422 - System Network Configuration Discovery",
    },
    "WRITE_EXTERNAL_STORAGE": {
        "reason": "Writes payloads or exfiltrated data to shared external storage.",
        "mitre": "T1409 - Stored Application Data",
    },
    "ACCESS_FINE_LOCATION": {
        "reason": "Accesses precise GPS location coordinates.",
        "mitre": "T1430 - Location Tracking",
    },
    "ACCESS_COARSE_LOCATION": {
        "reason": "Accesses approximate network-based device location.",
        "mitre": "T1430 - Location Tracking",
    },
    "CALL_PHONE": {
        "reason": "Initiates phone calls without user confirmation.",
        "mitre": "T1616 - Call Control",
    },
    "INTERNET": {
        "reason": "Opens network sockets for C2 communication or data exfiltration.",
        "mitre": "T1437 - Application Layer Protocol",
    },
    "WAKE_LOCK": {
        "reason": "Keeps CPU/screen awake to sustain background activity.",
        "mitre": "T1402 - Broadcast Receivers / Background Execution",
    },
}


class APKValidationError(ValueError):
    """Raised when an APK file is missing, invalid, or lacks a valid manifest."""


@dataclass
class ExtractionResult:
    """Result of static feature and metadata extraction from an APK."""

    features_df: pd.DataFrame
    metadata: dict[str, Any]
    declared_permissions: list[str] = field(default_factory=list)
    unavailable_features: dict[str, str] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Full SpySense static risk analysis verdict and explanation."""

    verdict: str
    prob_malware: float
    risk_level: str
    metadata: dict[str, Any]
    features_df: pd.DataFrame
    declared_permissions: list[str]
    unavailable_features: dict[str, str]
    reasons: pd.DataFrame


def _default_models_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "models"


def load_feature_schema(schema_path: str | Path | None = None) -> list[str]:
    """Load the ordered 149-feature schema from deployable_features.json."""
    path = Path(schema_path) if schema_path else _default_models_dir() / "deployable_features.json"
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    features = data.get("features")
    if not isinstance(features, list) or not features:
        raise ValueError(f"Invalid feature schema in {path}")
    return features


def load_artifacts(models_dir: str | Path | None = None) -> tuple[Any, Any, list[str]]:
    """Load the trained Random Forest model, imputer, and ordered feature schema."""
    base = Path(models_dir) if models_dir else _default_models_dir()
    model = joblib.load(base / "rf_static_deployable.joblib")
    imputer = joblib.load(base / "static_imputer.joblib")
    features = load_feature_schema(base / "deployable_features.json")
    return model, imputer, features


def split_permissions_by_schema(
    declared_permissions: Iterable[str],
    feature_schema: Iterable[str],
) -> tuple[list[str], list[str]]:
    """Split declared permissions into those in the model schema and those outside it."""
    schema_set = set(feature_schema)
    in_schema: list[str] = []
    outside_schema: list[str] = []
    for perm in declared_permissions:
        if perm in schema_set:
            in_schema.append(perm)
        else:
            outside_schema.append(perm)
    return in_schema, outside_schema


def _compute_container_stats(apk_path: Path) -> dict[str, int]:
    """Validate ZIP structure and manifest presence, and compute APK size/file counts."""
    if not apk_path.exists() or not apk_path.is_file():
        raise APKValidationError(f"APK file not found: {apk_path}")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infolist = zf.infolist()
            names = {info.filename for info in infolist}
            if "AndroidManifest.xml" not in names:
                raise APKValidationError("Invalid APK: missing AndroidManifest.xml")

            uncompressed_size = sum(info.file_size for info in infolist if not info.is_dir())
            files_inside = sum(1 for info in infolist if not info.is_dir())
    except zipfile.BadZipFile as exc:
        raise APKValidationError(f"Invalid ZIP/APK archive: {apk_path}") from exc

    return {
        "CFileSize": int(os.path.getsize(apk_path)),
        "UFileSize": int(uncompressed_size),
        "FilesInsideAPK": int(files_inside),
    }


def _safe_call(fn: Callable[[], Any], default: Any = None) -> Any:
    try:
        return fn()
    except Exception:
        return default


def validate_and_parse_apk(
    apk_path: str | Path,
    apk_loader: Callable[[str], Any] = APK,
) -> tuple[Any, dict[str, Any], dict[str, int]]:
    """Validate an APK file and parse its manifest metadata without executing it."""
    path = Path(apk_path)
    container_stats = _compute_container_stats(path)

    try:
        apk = apk_loader(str(path))
    except APKValidationError:
        raise
    except Exception as exc:
        raise APKValidationError(f"Androguard failed to parse APK: {exc}") from exc

    if not _safe_call(apk.is_valid_APK, False):
        raise APKValidationError("Invalid APK: Androguard reported malformed APK/manifest.")

    manifest_xml = _safe_call(apk.get_android_manifest_xml, None)
    package_name = _safe_call(apk.get_package, None)
    if manifest_xml is None or not package_name:
        raise APKValidationError("Invalid APK: malformed AndroidManifest.xml or missing package name.")

    metadata = {
        "file_name": path.name,
        "package_name": str(package_name).strip(),
        "app_name": _safe_call(apk.get_app_name, None),
        "version_name": _safe_call(apk.get_androidversion_name, None),
        "version_code": _safe_call(apk.get_androidversion_code, None),
        "min_sdk": _safe_call(apk.get_min_sdk_version, None),
        "target_sdk": _safe_call(apk.get_target_sdk_version, None),
        "activities_count": len(_safe_call(apk.get_activities, []) or []),
        "services_count": len(_safe_call(apk.get_services, []) or []),
        "receivers_count": len(_safe_call(apk.get_receivers, []) or []),
        **container_stats,
    }
    return apk, metadata, container_stats


def _normalize_permission(perm: str) -> str:
    """Normalize an Android permission string to its short KronoDroid column name."""
    cleaned = perm.strip()
    return cleaned.rsplit(".", 1)[-1] if "." in cleaned else cleaned


def extract_features(
    apk_path: str | Path,
    feature_names: list[str] | None = None,
    apk_loader: Callable[[str], Any] = APK,
) -> ExtractionResult:
    """Extract the exact 149-feature DataFrame from an APK without fabricating missing values."""
    expected_features = feature_names if feature_names is not None else load_feature_schema()
    apk, metadata, container_stats = validate_and_parse_apk(apk_path, apk_loader=apk_loader)

    unavailable_features: dict[str, str] = {}
    row: dict[str, float | int] = {}

    try:
        raw_permissions = apk.get_permissions()
        if raw_permissions is None:
            raise ValueError("get_permissions() returned None")
        declared_permissions = sorted({_normalize_permission(p) for p in raw_permissions if isinstance(p, str)})
        declared_set = set(declared_permissions)
        perm_extraction_ok = True
    except Exception as exc:
        declared_permissions = []
        declared_set = set()
        perm_extraction_ok = False
        perm_error = f"Permission extraction failed: {exc}"

    for feat in expected_features:
        if feat in CONTAINER_FEATURES:
            val = container_stats.get(feat)
            if val is None or val <= 0:
                row[feat] = np.nan
                unavailable_features[feat] = "Container size/count unavailable or non-positive."
            else:
                row[feat] = int(val)
        else:
            if perm_extraction_ok:
                row[feat] = 1 if feat in declared_set else 0
            else:
                row[feat] = np.nan
                unavailable_features[feat] = perm_error

    features_df = pd.DataFrame([row], columns=expected_features)
    return ExtractionResult(
        features_df=features_df,
        metadata=metadata,
        declared_permissions=declared_permissions,
        unavailable_features=unavailable_features,
    )


def _risk_level(prob: float) -> str:
    if prob >= 0.75:
        return "HIGH"
    if prob >= 0.40:
        return "MEDIUM"
    return "LOW"


def score_extraction(
    extraction: ExtractionResult,
    artifacts: tuple[Any, Any, list[str]],
    top_k: int = 5,
) -> AnalysisResult:
    """Validate extracted schema, impute missing values, and score with the RF model."""
    model, imputer, feature_names = artifacts
    if list(extraction.features_df.columns) != feature_names:
        raise ValueError("Extracted feature columns do not match expected model schema order.")
    if extraction.features_df.shape != (1, len(feature_names)):
        raise ValueError(f"Expected shape (1, {len(feature_names)}), got {extraction.features_df.shape}")

    X_imp = pd.DataFrame(
        imputer.transform(extraction.features_df),
        columns=feature_names,
        index=extraction.features_df.index,
    )
    prob_malware = float(model.predict_proba(X_imp)[0, 1])
    verdict = "MALWARE" if prob_malware >= 0.5 else "BENIGN"

    active = [
        (feat, float(X_imp.iloc[0][feat]), float(imp))
        for feat, imp in zip(feature_names, model.feature_importances_)
        if X_imp.iloc[0][feat] > 0
    ]
    active.sort(key=lambda item: item[2], reverse=True)

    reason_rows = []
    for feat, val, imp in active[:top_k]:
        kb = RISK_KNOWLEDGE_BASE.get(
            feat,
            {
                "reason": f"Static indicator '{feat}' is present (value={val:g}).",
                "mitre": "Unmapped Static Indicator",
            },
        )
        reason_rows.append(
            {
                "Feature": feat,
                "Value": val,
                "Importance": round(imp, 4),
                "Explanation": kb["reason"],
                "MITRE ATT&CK Mobile": kb["mitre"],
            }
        )

    return AnalysisResult(
        verdict=verdict,
        prob_malware=prob_malware,
        risk_level=_risk_level(prob_malware),
        metadata=extraction.metadata,
        features_df=extraction.features_df,
        declared_permissions=extraction.declared_permissions,
        unavailable_features=extraction.unavailable_features,
        reasons=pd.DataFrame(reason_rows),
    )


def analyze_apk(
    apk_path: str | Path,
    models_dir: str | Path | None = None,
    apk_loader: Callable[[str], Any] = APK,
    top_k: int = 5,
    artifacts: tuple[Any, Any, list[str]] | None = None,
) -> AnalysisResult:
    """Run full static APK validation, feature extraction, and RF risk scoring."""
    resolved_artifacts = artifacts if artifacts is not None else load_artifacts(models_dir)
    _, _, feature_names = resolved_artifacts
    extraction = extract_features(apk_path, feature_names=feature_names, apk_loader=apk_loader)
    return score_extraction(extraction, resolved_artifacts, top_k=top_k)
