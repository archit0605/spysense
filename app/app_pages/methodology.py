"""SpySense Methodology & Technical Note page."""

from __future__ import annotations

import streamlit as st

from app.design_system import hairline_rule, kv_grid_html, section_label
from app.ui_components import get_cached_artifacts, summarize_feature_schema

model, _, schema = get_cached_artifacts()
schema_counts = summarize_feature_schema(schema)

st.caption("Technical note on model training, temporal evaluation, schema composition, and static analysis limits.")
hairline_rule(tight=True)

section_label("01", "Classifier & temporal evaluation benchmarks")
st.html(
    kv_grid_html(
        [
            ("Classifier", f"Random Forest ({getattr(model, 'n_estimators', 200)} trees, random_state=42)"),
            ("Training corpus", "KronoDroid static (2008–2016, 61,977 apps)"),
            ("Temporal test split", "KronoDroid static (2017–2020, 13,251 apps)"),
            ("Temporal accuracy", "93.18% (vs. 97.44% random-split baseline)"),
            ("Precision / Recall", "96.41% / 93.75%"),
            ("F1-score / FPR", "95.06% / 8.17%"),
        ]
    )
)

section_label("02", f"Deployable schema architecture ({schema_counts['total']} features)")
col_a, col_b = st.columns(2, gap="large")
with col_a:
    st.table(
        {
            "Manifest permissions": f"{schema_counts['permissions']} binary indicators (`AndroidManifest.xml`)",
            "Container & file sizes": f"{schema_counts['container']} numeric metrics (`CFileSize`, `UFileSize`, `FilesInsideAPK`)",
            "Excluded aggregate counts": "16 KronoDroid summary fields omitted for APK reproducibility",
            "Unavailable handling": "Set to `np.nan` and imputed with fitted training median; never silently zeroed",
        },
        border="horizontal",
        width="stretch",
        alt="Feature group composition derived from the live deployment schema",
    )

with col_b:
    st.html('<div class="ss-label" style="margin-top:2px;">Verdict &amp; risk classification thresholds</div>')
    st.markdown(
        "- `MALWARE` verdict when predicted probability `>= 0.5000`; `BENIGN` otherwise.\n"
        "- `LOW` risk: `< 0.4000` · `MEDIUM` risk: `0.4000–0.7499` · `HIGH` risk: `>= 0.7500`.\n"
        "- Extracted component counts (`Activities`, `Services`, `Receivers`) are displayed in metadata for analyst inspection and excluded from model scoring."
    )

hairline_rule()

section_label("03", "Interpretability & operational boundaries")
st.markdown(
    "- **Global RF Importance vs. per-APK attribution:** Importance values displayed in *Feature insights* are corpus-wide Random Forest Gini weights for features active in the scanned APK, not per-sample SHAP attributions.\n"
    "- **Static-only execution guarantee:** Uploaded APKs are parsed in an isolated temporary directory using ZIP inspection and Androguard, then immediately deleted. DEX bytecode, native `.so` libraries, and runtime syscalls are not executed or inspected.\n"
    "- **Post-2016 permissions:** Newer Android permissions outside the KronoDroid 146-permission vocabulary are displayed under *Permission intelligence* with security context where known, without altering model inputs."
)
