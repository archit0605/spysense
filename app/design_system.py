"""SpySense design tokens, scoped CSS, inline SVG icons, and data-viz components."""

from __future__ import annotations

import base64
import html
import streamlit as st

# 1.5px stroke monochrome SVG icons for custom sidebar & pipeline
ICONS: dict[str, str] = {
    "overview": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/>'
        '<rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>'
    ),
    "scanner": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
        '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/>'
        '<path d="M12 3v3M21 12h-3M12 21v-3M3 12h3"/></svg>'
    ),
    "history": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></svg>'
    ),
    "reports": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>'
        '<path d="M14 2v6h6M8 13h8M8 17h5"/></svg>'
    ),
    "methodology": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>'
    ),
}

_WORDMARK_RAW = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28" width="24" height="24" fill="none">'
    '<path d="M14 2.5L4.5 6.5V13.6C4.5 19.6 8.5 24.9 14 26.6C19.5 24.9 23.5 19.6 23.5 13.6V6.5L14 2.5Z" '
    'stroke="#3D6BFF" stroke-width="1.5" fill="#1A1C20"/>'
    '<circle cx="14" cy="14" r="2.5" fill="#EDE9E0"/></svg>'
)


def _svg_b64_uri(svg_markup: str) -> str:
    encoded = base64.b64encode(svg_markup.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


WORDMARK_SVG = (
    f'<img src="{_svg_b64_uri(_WORDMARK_RAW)}" width="24" height="24" '
    'style="display:block;flex-shrink:0;" alt="" aria-hidden="true" />'
)

_NAV_ICON_CSS = "\n".join(
    f'[data-testid="stSidebar"] [class*="st-key-nav_"][class*="{slug}"] a::before {{\n'
    f'  mask-image: url("{_svg_b64_uri(svg)}");\n'
    f'  -webkit-mask-image: url("{_svg_b64_uri(svg)}");\n'
    f'}}'
    for slug, svg in ICONS.items()
)

_DESIGN_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Newsreader:opsz,wght@6..72,500;6..72,600&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --ss-bg: #121316;
  --ss-surface: #1A1C20;
  --ss-rule: #2A2D33;
  --ss-text: #EDE9E0;
  --ss-muted: #8D9096;
  --ss-accent: #3D6BFF;
  --ss-benign: #4E9F6E;
  --ss-medium: #D1943B;
  --ss-malware: #D65A5A;
  --ss-serif: 'Newsreader', Georgia, 'Times New Roman', serif;
  --ss-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --ss-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

/* Hide default Streamlit main menu clutter while keeping Deploy button and sidebar toggle */
[data-testid="stMainMenu"] {
  display: none !important;
}

[data-testid="stExpandSidebarButton"] {
  visibility: visible !important;
}

/* Typography & focus rings */
html, body, [data-testid="stAppViewContainer"] {
  font-family: var(--ss-sans);
  color: var(--ss-text);
}

h1, h2 {
  font-family: var(--ss-serif) !important;
  letter-spacing: -0.02em;
}

code, pre {
  font-family: var(--ss-mono) !important;
}

code {
  background-color: var(--ss-surface) !important;
  border: 1px solid var(--ss-rule) !important;
  color: var(--ss-text) !important;
  padding: 1px 5px !important;
  border-radius: 3px !important;
  font-size: 0.86em !important;
}

[data-testid="stCaptionContainer"] {
  color: #A2A6AD !important;
}

:focus-visible {
  outline: 2px solid var(--ss-accent) !important;
  outline-offset: 2px !important;
}

/* Scroll ergonomics: visible non-overlay desktop scrollbar & touch panning without scroll-chaining */
[data-testid="stMain"],
[data-testid="stSidebar"] {
  touch-action: pan-y;
  overscroll-behavior-y: contain;
}

[data-testid="stMain"] {
  scrollbar-gutter: stable;
  scrollbar-width: auto;
  scrollbar-color: #3A3E47 #121316;
}

[data-testid="stMain"]::-webkit-scrollbar {
  width: 10px;
  height: 10px;
}

[data-testid="stMain"]::-webkit-scrollbar-track {
  background: var(--ss-bg);
}

[data-testid="stMain"]::-webkit-scrollbar-thumb {
  background: #2F333B;
  border-radius: 5px;
  border: 2px solid var(--ss-bg);
}

[data-testid="stMain"]::-webkit-scrollbar-thumb:hover {
  background: #484E5A;
}

/* Prevent accidental drag-selection on UI chrome, structural labels, and decorative visuals */
[data-testid="stSidebar"] [class*="st-key-nav_"],
[data-testid="stSidebar"] [class*="st-key-nav_"] a,
[data-testid="stMain"] [data-testid="stPageLink"],
[data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapseButton"],
[data-testid="stFileUploaderDropzone"],
[data-testid="stExpander"] summary,
[data-testid="stSegmentedControl"],
.ss-brand-row,
.ss-label,
.ss-pipe-num,
.ss-gauge-track,
.ss-gauge-marker,
.ss-gauge-labels,
.ss-risk-pill,
.ss-meta-chip,
.ss-kv-k,
.ss-file-strip-k,
hr.ss-rule,
hr.ss-rule-tight {
  user-select: none;
  -webkit-user-select: none;
}

img,
svg,
[data-testid="stFileUploaderDropzone"],
[data-testid="stSidebar"] [class*="st-key-nav_"] a,
[data-testid="stMain"] [data-testid="stPageLink"] a {
  -webkit-user-drag: none;
}

/* Explicitly preserve intentional text selection on inputs, values, tables, and readable content */
input,
textarea,
[contenteditable="true"],
code,
pre,
table,
th,
td,
[data-testid="stTable"],
[data-testid="stDataFrame"],
[data-testid="stMarkdownContainer"],
[data-testid="stCaptionContainer"],
[data-testid="stAlert"],
.ss-hero-title,
.ss-hero-lead,
.ss-verdict-word,
.ss-gauge-legend,
.ss-kv-v,
.ss-file-strip-v,
.ss-pipe-title,
.ss-pipe-desc {
  user-select: text;
  -webkit-user-select: text;
}

/* Custom sidebar layout & navigation */
[data-testid="stSidebar"] {
  border-right: 1px solid var(--ss-rule) !important;
}

[data-testid="stSidebar"] [class*="st-key-nav_"] a {
  display: flex !important;
  align-items: center !important;
  gap: 10px !important;
  border-radius: 3px !important;
  padding: 8px 10px !important;
  border-left: 2px solid transparent !important;
  justify-content: flex-start !important;
  text-align: left !important;
  transition: background-color 160ms ease, border-color 160ms ease, color 160ms ease !important;
}

[data-testid="stSidebar"] [class*="st-key-nav_"] a::before {
  content: "";
  display: inline-block;
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  background-color: #9DA1A8;
  mask-repeat: no-repeat;
  mask-position: center;
  mask-size: contain;
  -webkit-mask-repeat: no-repeat;
  -webkit-mask-position: center;
  -webkit-mask-size: contain;
  transition: background-color 160ms ease;
}

[data-testid="stSidebar"] [class*="st-key-nav_"] a > div,
[data-testid="stSidebar"] [class*="st-key-nav_"] a p {
  text-align: left !important;
  justify-content: flex-start !important;
  width: auto !important;
}

[data-testid="stSidebar"] [class*="st-key-nav_"] a:hover {
  background-color: var(--ss-surface) !important;
}

[data-testid="stSidebar"] [class*="st-key-nav_"] a:hover::before {
  background-color: var(--ss-text);
}

[data-testid="stSidebar"] [class*="st-key-nav_active_"] a {
  background-color: var(--ss-surface) !important;
  border-left: 3px solid var(--ss-accent) !important;
  font-weight: 600 !important;
}

[data-testid="stSidebar"] [class*="st-key-nav_active_"] a::before {
  background-color: var(--ss-accent) !important;
}

/* Main-area secondary page_link pills */
[data-testid="stMain"] [data-testid="stPageLink"] a {
  display: inline-flex !important;
  align-items: center !important;
  gap: 8px !important;
  background-color: var(--ss-surface) !important;
  border: 1px solid var(--ss-rule) !important;
  border-radius: 3px !important;
  padding: 7px 14px !important;
  transition: border-color 160ms ease, background-color 160ms ease !important;
}

[data-testid="stMain"] [data-testid="stPageLink"] a:hover {
  border-color: var(--ss-accent) !important;
  background-color: #1F2228 !important;
}

/* Restyle native file uploader into precision drop zone */
[data-testid="stFileUploaderDropzone"] {
  background-color: var(--ss-surface) !important;
  border: 1px dashed var(--ss-rule) !important;
  border-radius: 4px !important;
  padding: 20px 16px !important;
  transition: border-color 180ms ease, background-color 180ms ease !important;
}

[data-testid="stFileUploaderDropzone"]:hover,
[data-testid="stFileUploaderDropzone"]:focus-within {
  border-color: var(--ss-accent) !important;
}

[data-testid="stFileUploaderDropzone"] button {
  border-radius: 3px !important;
  border: 1px solid var(--ss-rule) !important;
  transition: border-color 160ms ease, background-color 160ms ease !important;
}

/* Buttons: 2-4px radius & 160ms hover */
.stButton button,
.stDownloadButton button {
  border-radius: 3px !important;
  transition: background-color 160ms ease, border-color 160ms ease, transform 160ms ease !important;
}

.stButton button:hover,
.stDownloadButton button:hover {
  transform: translateY(-1px);
}

/* Reusable HTML/CSS design primitives */
.ss-rule {
  border: 0;
  border-top: 1px solid var(--ss-rule);
  margin: 24px 0;
}

.ss-rule-tight {
  border: 0;
  border-top: 1px solid var(--ss-rule);
  margin: 12px 0;
}

.ss-label {
  font-family: var(--ss-mono);
  font-size: 11px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ss-muted);
  margin-bottom: 6px;
}

.ss-brand-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 4px 0 12px 0;
  border-bottom: 1px solid var(--ss-rule);
  margin-bottom: 12px;
}

.ss-brand-name {
  font-family: var(--ss-serif);
  font-size: 1.25rem;
  font-weight: 600;
  color: var(--ss-text);
  letter-spacing: -0.02em;
}

.ss-hero-title {
  font-family: var(--ss-serif);
  font-size: clamp(2.1rem, 3.2vw, 3rem);
  font-weight: 600;
  line-height: 1.06;
  letter-spacing: -0.025em;
  color: var(--ss-text);
  margin: 8px 0 14px 0;
}

.ss-hero-lead {
  font-size: 1rem;
  line-height: 1.6;
  color: var(--ss-muted);
  max-width: 54ch;
  margin-bottom: 16px;
}

.ss-meta-line {
  font-family: var(--ss-mono);
  font-size: 11px;
  color: #A2A6AD;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ss-meta-chip {
  white-space: nowrap;
  padding: 3px 9px;
  background: var(--ss-surface);
  border: 1px solid var(--ss-rule);
  border-radius: 3px;
}

.ss-file-strip {
  background: var(--ss-surface);
  border: 1px solid var(--ss-rule);
  border-radius: 3px;
  padding: 12px 14px;
  margin: 10px 0 12px 0;
  font-family: var(--ss-mono);
  font-size: 12px;
}

.ss-file-strip-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 16px;
}

.ss-file-strip-span {
  grid-column: 1 / -1;
}

.ss-file-strip-k {
  color: #9DA1A8;
  font-size: 10.5px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  display: block;
  margin-bottom: 2px;
}

.ss-file-strip-v {
  color: var(--ss-text);
  overflow-wrap: anywhere;
  font-size: 11.5px;
  line-height: 1.4;
}

.ss-pipeline {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  border-top: 1px solid var(--ss-rule);
  border-bottom: 1px solid var(--ss-rule);
  margin: 8px 0 24px 0;
}

.ss-pipe-step {
  padding: 16px 12px 16px 0;
  border-right: 1px solid var(--ss-rule);
  padding-left: 12px;
}

.ss-pipe-step:first-child {
  padding-left: 0;
}

.ss-pipe-step:last-child {
  border-right: 0;
}

.ss-pipe-num {
  font-family: var(--ss-mono);
  font-size: 11px;
  color: var(--ss-accent);
  margin-bottom: 4px;
}

.ss-pipe-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--ss-text);
  margin-bottom: 4px;
}

.ss-pipe-desc {
  font-size: 12px;
  color: var(--ss-muted);
  line-height: 1.4;
}

.ss-verdict-wrap {
  border-top: 1px solid var(--ss-rule);
  border-bottom: 1px solid var(--ss-rule);
  padding: 20px 0;
  margin: 12px 0 20px 0;
}

.ss-verdict-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
}

.ss-verdict-word {
  font-family: var(--ss-serif);
  font-size: clamp(2.1rem, 3vw, 2.85rem);
  font-weight: 600;
  line-height: 1;
  letter-spacing: -0.02em;
}

.ss-risk-pill {
  display: inline-block;
  font-family: var(--ss-mono);
  font-size: 12px;
  font-weight: 500;
  padding: 4px 10px;
  border-radius: 3px;
  border: 1px solid currentColor;
  letter-spacing: 0.05em;
}

.ss-gauge-box {
  margin-top: 18px;
}

.ss-gauge-track {
  position: relative;
  height: 8px;
  background: var(--ss-surface);
  border: 1px solid var(--ss-rule);
  border-radius: 2px;
  overflow: visible;
}

.ss-gauge-fill {
  height: 100%;
  border-radius: 2px;
  transition: width 200ms ease;
}

.ss-gauge-marker {
  position: absolute;
  top: -4px;
  width: 1px;
  height: 14px;
  background: var(--ss-muted);
}

.ss-gauge-labels {
  position: relative;
  height: 18px;
  font-family: var(--ss-mono);
  font-size: 10.5px;
  color: #9DA1A8;
  margin-top: 6px;
}

.ss-gauge-lbl {
  position: absolute;
  top: 0;
  white-space: nowrap;
}

.ss-gauge-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-family: var(--ss-mono);
  font-size: 10.5px;
  color: #9DA1A8;
  margin-top: 6px;
}

.ss-verdict-score-col {
  text-align: right;
}

.ss-verdict-score-row {
  display: flex;
  align-items: center;
  gap: 12px;
  justify-content: flex-end;
}

.ss-kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  border-top: 1px solid var(--ss-rule);
  margin: 8px 0 16px 0;
}

.ss-kv-cell {
  padding: 10px 12px 10px 0;
  border-bottom: 1px solid var(--ss-rule);
}

.ss-kv-k {
  font-family: var(--ss-mono);
  font-size: 11px;
  color: var(--ss-muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.ss-kv-v {
  font-family: var(--ss-mono);
  font-size: 13px;
  color: var(--ss-text);
  margin-top: 2px;
  word-break: break-word;
}

[data-testid="stTable"] table {
  width: 100%;
  overflow-wrap: anywhere;
}

@media (max-width: 1024px) {
  .ss-pipeline {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .ss-pipe-step {
    border-bottom: 1px solid var(--ss-rule);
  }
  .ss-pipe-step:nth-child(odd) {
    padding-left: 0;
  }
  .ss-pipe-step:nth-child(even) {
    border-right: 0;
  }
}

@media (max-width: 640px) {
  .ss-pipeline,
  .ss-kv-grid,
  .ss-file-strip-grid {
    grid-template-columns: 1fr;
  }
  .ss-pipe-step {
    border-right: 0;
    padding-left: 0;
  }
  .ss-verdict-score-col {
    text-align: left;
  }
  .ss-verdict-score-row {
    justify-content: flex-start;
  }
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition: none !important;
    animation: none !important;
  }
}
</style>
"""


def inject_design_system() -> None:
    """Inject SpySense design tokens, typography, and scoped component styles."""
    st.html(_DESIGN_CSS.replace("</style>", f"{_NAV_ICON_CSS}\n</style>"))


def hairline_rule(*, tight: bool = False) -> None:
    """Render a 1px hairline divider instead of heavy Streamlit dividers or boxes."""
    cls = "ss-rule-tight" if tight else "ss-rule"
    st.html(f'<hr class="{cls}" />')


def section_label(index: str, text: str) -> None:
    """Render a small-caps numbered monospace section label."""
    st.html(f'<div class="ss-label">{html.escape(index)} &middot; {html.escape(text)}</div>')


def pipeline_diagram_html(total_features: int) -> str:
    """Return an inline HTML/CSS diagrammatic view of the real static pipeline."""
    steps = [
        ("01", "Validate APK", "ZIP integrity and AndroidManifest.xml presence"),
        ("02", "Parse Manifest", "Package, SDKs, components, and permissions"),
        ("03", f"Extract {total_features}", "Schema-ordered static vector; NaN on failure"),
        ("04", "Random Forest", "Median imputer + 200-tree classifier"),
        ("05", "Risk Score", "Verdict >= 0.50; LOW / MEDIUM / HIGH bands"),
        ("06", "ATT&CK Insights", "Global RF weights + mobile technique map"),
    ]
    cells = "".join(
        f'<div class="ss-pipe-step">'
        f'<div class="ss-pipe-num">{num}</div>'
        f'<div class="ss-pipe-title">{html.escape(title)}</div>'
        f'<div class="ss-pipe-desc">{html.escape(desc)}</div>'
        f"</div>"
        for num, title, desc in steps
    )
    return f'<div class="ss-pipeline" role="region" aria-label="Static analysis pipeline stages">{cells}</div>'


def score_gauge_html(
    prob: float,
    verdict: str,
    risk_level: str,
    *,
    package_name: str,
    app_name: str,
    version_str: str,
    timestamp: str | None,
    low_max: float,
    verdict_cutoff: float,
    high_min: float,
) -> str:
    """Render the serif Verdict, Risk badge, and Malware Score threshold scale."""
    verdict_color = "var(--ss-malware)" if verdict == "MALWARE" else "var(--ss-benign)"
    risk_color = {
        "HIGH": "var(--ss-malware)",
        "MEDIUM": "var(--ss-medium)",
        "LOW": "var(--ss-benign)",
    }.get(risk_level, "var(--ss-accent)")
    pct = max(0.0, min(100.0, prob * 100.0))
    ts_line = f" &middot; {html.escape(timestamp)}" if timestamp else ""

    return (
        f'<div class="ss-verdict-wrap">'
        f'  <div class="ss-verdict-top">'
        f'    <div>'
        f'      <div class="ss-label">Assessment verdict &middot; {html.escape(app_name)}</div>'
        f'      <div class="ss-verdict-word" style="color:{verdict_color};">{html.escape(verdict)}</div>'
        f'      <div style="font-family:var(--ss-mono);font-size:12px;color:var(--ss-muted);margin-top:8px;">'
        f'        {html.escape(package_name)} &middot; {html.escape(version_str)}{ts_line}'
        f'      </div>'
        f'    </div>'
        f'    <div class="ss-verdict-score-col">'
        f'      <div class="ss-label">Malware score &amp; risk</div>'
        f'      <div class="ss-verdict-score-row">'
        f'        <span style="font-family:var(--ss-mono);font-size:1.75rem;font-weight:500;color:var(--ss-text);">{prob:.4f}</span>'
        f'        <span class="ss-risk-pill" style="color:{risk_color};">RISK: {html.escape(risk_level)}</span>'
        f'      </div>'
        f'    </div>'
        f'  </div>'
        f'  <div class="ss-gauge-box">'
        f'    <div class="ss-gauge-track" role="img" aria-label="Malware score {prob:.4f} relative to LOW {low_max:.2f}, verdict {verdict_cutoff:.2f}, and HIGH {high_min:.2f} thresholds">'
        f'      <div class="ss-gauge-fill" style="width:{pct:.2f}%;background:{risk_color};"></div>'
        f'      <div class="ss-gauge-marker" style="left:{low_max * 100:.0f}%;" title="LOW/MEDIUM ({low_max:.2f})"></div>'
        f'      <div class="ss-gauge-marker" style="left:{verdict_cutoff * 100:.0f}%;background:var(--ss-text);" title="Verdict cutoff ({verdict_cutoff:.2f})"></div>'
        f'      <div class="ss-gauge-marker" style="left:{high_min * 100:.0f}%;" title="MEDIUM/HIGH ({high_min:.2f})"></div>'
        f'    </div>'
        f'    <div class="ss-gauge-labels">'
        f'      <span class="ss-gauge-lbl" style="left:0;">0.00</span>'
        f'      <span class="ss-gauge-lbl" style="left:{low_max * 100:.0f}%;transform:translateX(-95%);">{low_max:.2f}</span>'
        f'      <span class="ss-gauge-lbl" style="left:{verdict_cutoff * 100:.0f}%;transform:translateX(-5%);color:var(--ss-text);">{verdict_cutoff:.2f}</span>'
        f'      <span class="ss-gauge-lbl" style="left:{high_min * 100:.0f}%;transform:translateX(-50%);">{high_min:.2f}</span>'
        f'      <span class="ss-gauge-lbl" style="right:0;">1.00</span>'
        f'    </div>'
        f'    <div class="ss-gauge-legend">'
        f'      <span>LOW &lt; {low_max:.2f}</span>'
        f'      <span>MEDIUM {low_max:.2f}&ndash;0.7499</span>'
        f'      <span style="color:var(--ss-text);">MALWARE CUTOFF &ge; {verdict_cutoff:.2f}</span>'
        f'      <span>HIGH &ge; {high_min:.2f}</span>'
        f'    </div>'
        f'  </div>'
        f'</div>'
    )


def kv_grid_html(items: list[tuple[str, str]]) -> str:
    """Render an aligned monospace key-value grid separated by 1px hairline rules."""
    cells = "".join(
        f'<div class="ss-kv-cell">'
        f'<div class="ss-kv-k">{html.escape(k)}</div>'
        f'<div class="ss-kv-v">{html.escape(v)}</div>'
        f'</div>'
        for k, v in items
    )
    return f'<div class="ss-kv-grid">{cells}</div>'
