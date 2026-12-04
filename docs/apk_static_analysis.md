# SpySense Android APK Static Analysis Engine

## 1. Extraction Architecture

The static analysis engine lives in [`app/apk_analyzer.py`](../app/apk_analyzer.py) and is designed for direct reuse in the Streamlit UI (`app/`). **Uploaded APKs are never executed.**

```text
APK Path
  │
  ├─► _compute_container_stats()      (zipfile + os.path.getsize)
  │     ├── Rejects missing files, non-ZIP files, and missing AndroidManifest.xml
  │     └── Extracts CFileSize, UFileSize, FilesInsideAPK
  │
  ├─► validate_and_parse_apk()        (androguard.core.apk.APK)
  │     ├── Verifies apk.is_valid_APK(), manifest XML, and package name
  │     └── Extracts app metadata (package, version, SDKs, component counts)
  │
  ├─► extract_features()              (models/deployable_features.json)
  │     ├── Maps 146 Android permissions (1 if declared, 0 if undeclared)
  │     ├── Records extraction failures as np.nan + unavailable_features
  │     └── Preserves exact 149-column schema & order
  │
  └─► analyze_apk()                   (models/static_imputer.joblib + rf_static_deployable.joblib)
        ├── Imputes any unavailable values via fitted median imputer
        ├── Predicts Malware probability, verdict, and risk level
        └── Maps active top features to plain-English + MITRE ATT&CK Mobile reasons
```

## 2. Feature Mapping (149 Features)

| Group | Count | Schema Range | Extraction Source |
| :--- | :---: | :--- | :--- |
| **Standard Android Permissions** | 146 | `ACCESS_BACKGROUND_LOCATION` … `WRITE_SYNC_SETTINGS` | `APK.get_permissions()` normalized via suffix after `.` (`1` = declared, `0` = undeclared). |
| **Compressed APK Size** | 1 | `CFileSize` | `os.path.getsize(apk_path)` in bytes. |
| **Uncompressed APK Size** | 1 | `UFileSize` | Sum of uncompressed `file_size` across all non-directory ZIP entries. |
| **Files Inside APK** | 1 | `FilesInsideAPK` | Count of non-directory entries in the APK ZIP archive. |

## 3. Unavailable & Unsupported Features

- **Unavailable features during parsing**: If `apk.get_permissions()` raises an exception or returns `None`, the 146 permission features are **not** silently set to `0`. Instead, they are set to `np.nan` and recorded in `ExtractionResult.unavailable_features` with the failure reason, then handled explicitly by `models/static_imputer.joblib`.
- **Excluded KronoDroid features (16 features)**: As documented in `notebooks/02_explore.ipynb` and `notebooks/06_demo_prep.ipynb`, 16 aggregate/intent-count columns (`nr_permissions`, `normal`, `dangerous`, `signature`, `custom_yes`, `nr_custom`, `total_perm`, `Activities`, `NrIntServices`, `NrIntServicesActions`, `NrIntActivities`, `NrIntActivitiesActions`, `NrIntReceivers`, `NrIntReceiversActions`, `TotalIntentFilters`, `NrServices`) were already excluded from the deployable 149-feature model because their exact KronoDroid counting semantics cannot be guaranteed identically from arbitrary APKs.

## 4. Known Limitations

- **Static manifest & container features only**: The engine does not decompile or execute DEX bytecode, inspect native `.so` libraries, or capture runtime syscalls.
- **Temporal concept drift**: The underlying `rf_static_deployable.joblib` model was trained on KronoDroid apps up to `2016` and validated on `2017–2020` (93.18% accuracy, 8.17% FPR); newer Android APIs/permissions post-2020 are outside the training distribution.
- **Test fixtures**: Unit tests in [`tests/test_apk_analyzer.py`](../tests/test_apk_analyzer.py) validate ZIP/manifest rejection with real Androguard and test full 149-feature extraction/prediction using synthetic APK fixtures.

## 5. How to Run

### Python API
```python
from app.apk_analyzer import analyze_apk

result = analyze_apk("path/to/sample.apk")
print(result.verdict, result.prob_malware, result.risk_level)
print(result.reasons)
```

### Unit Tests
```bash
.venv\Scripts\pytest.exe -v tests/test_apk_analyzer.py
```
