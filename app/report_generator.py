"""Self-contained HTML and PDF scan report generators for SpySense."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Iterable

from fpdf import FPDF

from app.apk_analyzer import AnalysisResult, split_permissions_by_schema


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else "N/A"))


def _pdf_safe(value: object) -> str:
    text = str(value if value is not None else "N/A")
    return text.encode("latin-1", "replace").decode("latin-1")


def generate_html_report(
    result: AnalysisResult,
    feature_schema: Iterable[str],
) -> str:
    """Build a standalone HTML scan report without exposing server filesystem paths."""
    meta = result.metadata
    in_schema_perms, outside_schema_perms = split_permissions_by_schema(
        result.declared_permissions, feature_schema
    )
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if result.reasons.empty:
        reasons_html = "<p class=\"muted\">No active risk indicators found in the 149-feature schema.</p>"
    else:
        rows = []
        for _, r in result.reasons.iterrows():
            rows.append(
                "<tr>"
                f"<td><code>{_esc(r['Feature'])}</code></td>"
                f"<td><code>{_esc(r['Value'])}</code></td>"
                f"<td>{_esc(r['Importance'])}</td>"
                f"<td>{_esc(r['Explanation'])}</td>"
                f"<td><code>{_esc(r['MITRE ATT&CK Mobile'])}</code></td>"
                "</tr>"
            )
        reasons_html = (
            "<table><thead><tr>"
            "<th>Observed Feature</th><th>Value</th><th>Global RF Importance</th>"
            "<th>Inferred Risk Explanation</th><th>MITRE ATT&amp;CK Mobile</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        )

    perms_list = ", ".join(f"<code>{_esc(p)}</code>" for p in in_schema_perms) or "<span class=\"muted\">None</span>"
    outside_list = ", ".join(f"<code>{_esc(p)}</code>" for p in outside_schema_perms) or "<span class=\"muted\">None</span>"
    verdict_color = "#DC2626" if result.verdict == "MALWARE" else "#16A34A"
    risk_color = {"HIGH": "#DC2626", "MEDIUM": "#D97706", "LOW": "#16A34A"}.get(result.risk_level, "#38BDF8")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SpySense Security Assessment - {_esc(meta.get('package_name'))}</title>
  <style>
    :root {{ --bg: #0B0F14; --surface: #111820; --surface-2: #17212B; --border: #24303D; --text: #F5F5F0; --muted: #9BA6B2; --accent: #38BDF8; }}
    body {{ font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 2rem auto; max-width: 960px; padding: 0 1.25rem; line-height: 1.55; font-size: 14px; }}
    header {{ border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.5rem; }}
    h1 {{ font-family: "Plus Jakarta Sans", Inter, sans-serif; font-size: 1.45rem; margin: 0 0 0.25rem 0; font-weight: 600; letter-spacing: -0.02em; }}
    h2 {{ font-family: "Plus Jakarta Sans", Inter, sans-serif; font-size: 1.05rem; margin: 1.75rem 0 0.75rem 0; padding-bottom: 0.35rem; border-bottom: 1px solid var(--border); font-weight: 600; color: var(--text); }}
    .muted {{ color: var(--muted); font-size: 0.9rem; }}
    .summary {{ background: var(--surface); border: 1px solid var(--border); border-left: 4px solid {verdict_color}; border-radius: 6px; padding: 1rem 1.25rem; margin: 1rem 0; }}
    .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 4px; font-weight: 600; font-size: 0.85rem; color: #fff; background: {verdict_color}; }}
    .risk-badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 4px; font-weight: 600; font-size: 0.85rem; color: #fff; background: {risk_color}; }}
    table {{ width: 100%; border-collapse: collapse; margin: 0.75rem 0; background: var(--surface); border: 1px solid var(--border); }}
    th, td {{ border: 1px solid var(--border); padding: 0.55rem 0.75rem; text-align: left; vertical-align: top; }}
    th {{ background: var(--surface-2); color: #CBD5E1; font-weight: 600; font-size: 0.85rem; }}
    code {{ font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--surface-2); color: #E2E8F0; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.85em; }}
    ul {{ padding-left: 1.25rem; }}
    li {{ margin-bottom: 0.35rem; }}
    @media print {{
      :root {{ --bg: #ffffff; --surface: #f8fafc; --border: #cbd5e1; --text: #0f172a; --muted: #475569; }}
      th {{ background: #f1f5f9; color: #0f172a; }}
      code {{ background: #f1f5f9; color: #0f172a; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>SpySense &mdash; Static Android Security Assessment</h1>
    <div class="muted">Generated: {_esc(generated_at)} &nbsp;|&nbsp; Analysis Mode: <strong>Static Only (APK Never Executed)</strong></div>
  </header>

  <div class="summary">
    <strong>Verdict:</strong> <span class="badge">{_esc(result.verdict)}</span>
    &nbsp;&nbsp;<strong>Malware Score:</strong> <code>{result.prob_malware:.4f}</code>
    &nbsp;&nbsp;<strong>Risk Category:</strong> <span class="risk-badge">{_esc(result.risk_level)}</span>
    <p class="muted" style="margin: 0.65rem 0 0 0;">
      Disclaimer: This verdict is a probabilistic machine-learning assessment derived from static manifest permissions and APK container metrics, not a definitive malware verdict or security guarantee.
    </p>
  </div>

  <h2>1. APK Identification &amp; Technical Findings</h2>
  <table>
    <tbody>
      <tr><th>File Name</th><td><code>{_esc(meta.get('file_name'))}</code></td><th>Package Name</th><td><code>{_esc(meta.get('package_name'))}</code></td></tr>
      <tr><th>App Name</th><td>{_esc(meta.get('app_name'))}</td><th>Version</th><td><code>{_esc(meta.get('version_name'))}</code> (code: <code>{_esc(meta.get('version_code'))}</code>)</td></tr>
      <tr><th>Min / Target SDK</th><td><code>{_esc(meta.get('min_sdk'))}</code> / <code>{_esc(meta.get('target_sdk'))}</code></td><th>Components (Act / Svc / Rcv)</th><td><code>{_esc(meta.get('activities_count'))} / {_esc(meta.get('services_count'))} / {_esc(meta.get('receivers_count'))}</code></td></tr>
      <tr><th>Compressed Size (CFileSize)</th><td><code>{(meta.get('CFileSize') or 0):,}</code> bytes</td><th>Uncompressed Size (UFileSize)</th><td><code>{(meta.get('UFileSize') or 0):,}</code> bytes</td></tr>
      <tr><th>Files Inside APK</th><td><code>{(meta.get('FilesInsideAPK') or 0):,}</code></td><th>Model Feature Availability</th><td><code>{149 - len(result.unavailable_features)} / 149</code> extracted ({len(result.unavailable_features)} unavailable)</td></tr>
    </tbody>
  </table>

  <h2>2. Permission Analysis ({len(result.declared_permissions)} Declared)</h2>
  <p><strong>Matched to 146-Permission Model Schema ({len(in_schema_perms)}):</strong><br />{perms_list}</p>
  <p><strong>Outside Model Schema ({len(outside_schema_perms)}):</strong><br />{outside_list}</p>

  <h2>3. Feature Insights &amp; MITRE ATT&amp;CK Mobile Mappings</h2>
  <p class="muted">Note: Global RF Importance reflects how strongly each active feature contributes across the training corpus, not a per-sample SHAP attribution.</p>
  {reasons_html}

  <h2>4. Limitations &amp; Disclaimer</h2>
  <ul>
    <li>Static analysis only: DEX bytecode, native libraries, and runtime syscalls are not executed or inspected.</li>
    <li>Model trained on KronoDroid (2008&ndash;2016) and temporally validated on 2017&ndash;2020 (93.18% accuracy, 8.17% FPR); newer Android permissions outside the 149-feature schema are reported under Permission Analysis but not scored.</li>
  </ul>
</body>
</html>
"""


def generate_pdf_report(
    result: AnalysisResult,
    feature_schema: Iterable[str],
) -> bytes:
    """Build a standalone PDF scan report without exposing server filesystem paths."""
    meta = result.metadata
    in_schema_perms, outside_schema_perms = split_permissions_by_schema(
        result.declared_permissions, feature_schema
    )
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 9, _pdf_safe("SpySense - Static Android Security Assessment"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(
        0,
        5,
        _pdf_safe(f"Generated: {generated_at} | Mode: Static Only (APK Never Executed)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(
        0,
        7,
        _pdf_safe(
            f"Verdict: {result.verdict}  |  Malware Score: {result.prob_malware:.4f}  |  Risk Category: {result.risk_level}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        _pdf_safe(
            "Disclaimer: Machine-learning predictions are probabilistic risk assessments based on static "
            "manifest and container features, not definitive malware verdicts or security guarantees."
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, _pdf_safe("1. APK Identification & Technical Findings"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    meta_lines = [
        f"File Name: {meta.get('file_name', 'N/A')}",
        f"Package Name: {meta.get('package_name', 'N/A')} | App Name: {meta.get('app_name', 'N/A')}",
        f"Version: {meta.get('version_name', 'N/A')} (code: {meta.get('version_code', 'N/A')})",
        f"Min SDK: {meta.get('min_sdk', 'N/A')} | Target SDK: {meta.get('target_sdk', 'N/A')}",
        f"Components (Act/Svc/Rcv): {meta.get('activities_count', 0)} / {meta.get('services_count', 0)} / {meta.get('receivers_count', 0)}",
        f"Sizes: CFileSize={(meta.get('CFileSize') or 0):,} B | UFileSize={(meta.get('UFileSize') or 0):,} B | FilesInsideAPK={(meta.get('FilesInsideAPK') or 0):,}",
        f"Model Feature Availability: {149 - len(result.unavailable_features)} / 149 extracted ({len(result.unavailable_features)} unavailable)",
    ]
    for line in meta_lines:
        pdf.cell(0, 5.5, _pdf_safe(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(
        0,
        7,
        _pdf_safe(f"2. Permission Analysis ({len(result.declared_permissions)} Declared)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        _pdf_safe(f"Matched to 146-Permission Schema ({len(in_schema_perms)}): {', '.join(in_schema_perms) or 'None'}"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(1)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        _pdf_safe(f"Outside Model Schema ({len(outside_schema_perms)}): {', '.join(outside_schema_perms) or 'None'}"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, _pdf_safe("3. Feature Insights & MITRE ATT&CK Mobile Mappings"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        4.5,
        _pdf_safe("Note: Global RF Importance reflects training-corpus feature weight, not per-sample SHAP attribution."),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_font("Helvetica", "", 9)
    if result.reasons.empty:
        pdf.cell(0, 5.5, _pdf_safe("No active risk indicators found in the 149-feature schema."), new_x="LMARGIN", new_y="NEXT")
    else:
        for _, r in result.reasons.iterrows():
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5,
                _pdf_safe(
                    f"- {r['Feature']} (value={r['Value']}, global_rf_importance={r['Importance']}): "
                    f"{r['Explanation']} [{r['MITRE ATT&CK Mobile']}]"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, _pdf_safe("4. Limitations & Disclaimer"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        _pdf_safe(
            "- Static analysis only: DEX bytecode, native libraries, and runtime behavior are not executed or inspected.\n"
            "- Model trained on KronoDroid (2008-2016) and validated on 2017-2020 (93.18% accuracy, 8.17% FPR); "
            "post-2016 Android permissions outside the 149-feature schema are reported under Permission Analysis but not scored."
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    return bytes(pdf.output())
