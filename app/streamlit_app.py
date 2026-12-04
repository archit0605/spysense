"""SpySense — Static Android Security Threat Analyzer (Multipage Entrypoint)."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.design_system import WORDMARK_SVG, inject_design_system  # noqa: E402
from app.ui_components import get_cached_artifacts, init_session_state  # noqa: E402

st.set_page_config(
    page_icon=":material/shield_lock:",
    layout="wide",
)

init_session_state()
inject_design_system()
if st.session_state.pop("just_scanned", False):
    st.toast("Static APK scan complete", icon=":material/check_circle:")
model, _, schema = get_cached_artifacts()

NAV_SPECS = [
    ("01", "overview", "app_pages/overview.py", "Overview", True, "Product overview, static pipeline diagram, schema breakdown, and APK upload."),
    ("02", "scanner", "app_pages/apk_analysis.py", "APK Scanner", False, "Upload an APK and inspect verdict, threshold gauge, metadata, permissions, and MITRE ATT&CK Mobile mappings."),
    ("03", "history", "app_pages/history.py", "Analysis History", False, "Session-scoped audit log of analyzed APKs."),
    ("04", "reports", "app_pages/reports.py", "Security Reports", False, "Formal assessment report preview and HTML/PDF export."),
    ("05", "methodology", "app_pages/methodology.py", "Methodology", False, "Technical note on Random Forest benchmarks, schema counts, and static boundaries."),
]

page_objects: dict[str, st.Page] = {}
for _num, slug, path, title, is_default, help_txt in NAV_SPECS:
    page_objects[slug] = st.Page(
        path,
        title=title,
        default=is_default,
        help=help_txt,
    )

current_page = st.navigation(list(page_objects.values()), position="hidden")

with st.sidebar:
    st.html(
        f'<div class="ss-brand-row">'
        f'  {WORDMARK_SVG}'
        f'  <div>'
        f'    <div class="ss-brand-name">SpySense</div>'
        f'    <div class="ss-label" style="margin:0;">Static Threat Lab</div>'
        f'  </div>'
        f'</div>'
    )

    for num, slug, _path, title, _is_default, _help_txt in NAV_SPECS:
        p_obj = page_objects[slug]
        is_active = current_page.title == title
        row_key = f"nav_{'active_' if is_active else ''}{slug}"
        with st.container(key=row_key):
            st.page_link(p_obj, label=f"{num}  {title}", width="stretch")

    st.html('<hr class="ss-rule-tight" />')
    n_trees = getattr(model, "n_estimators", "RF")
    st.html(
        f'<div style="font-family:var(--ss-mono);font-size:11px;color:#9DA1A8;line-height:1.7;">'
        f'<div>MODEL &middot; RF ({n_trees} trees)</div>'
        f'<div>SCHEMA &middot; {len(schema)} features</div>'
        f'<div>SESSION &middot; {len(st.session_state["scan_history"])} scan(s)</div>'
        f'<div>EXECUTION &middot; Disabled</div>'
        f'</div>'
    )

if current_page.title != "Overview":
    st.title(current_page.title, anchor=False)

current_page.run()
