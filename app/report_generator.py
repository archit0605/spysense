"""Self-contained HTML scan report generator for SpySense."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Iterable

from fpdf import FPDF

from app.apk_analyzer import AnalysisResult, split_permissions_by_schema


def _pdf_safe(value: object) -> str:
    text = str(value if value is not None else "N/A")
    return text.encode("latin-1", "replace").decode("latin-1")


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else "N/A"))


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
        reasons_html = "<p>No active risk indicators found in the 149-feature schema.</p>"
    else:
        rows = []
        for _, r in result.reasons.iterrows():
            rows.append(
                "<tr>"
                f"<td><code>{_esc(r['Feature'])}</code></td>"
                f"<td>{_esc(r['Value'])}</td>"
                f"<td>{_esc(r['Importance'])}</td>"
                f"<td>{_esc(r['Explanation'])}</td>"
                f"<td>{_esc(r['MITRE ATT&CK Mobile'])}</td>"
                "</tr>"
            )
        reasons_html = (
            "<table><thead><tr>"
            "<th>Feature</th><th>Observed Value</th><th>Model Importance</th>"
            "<th>Inferred Risk Explanation</th><th>MITRE ATT&amp;CK Mobile</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        )

    perms_list = ", ".join(f"<code>{_esc(p)}</code>" for p in in_schema_perms) or "None"
    outside_list = ", ".join(f"<code>{_esc(p)}</code>" for p in outside_schema_perms) or "None"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SpySense Static Scan Report - {_esc(meta.get('package_name'))}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 920px; color: #1f2937; line-height: 1.5; }}
    h1, h2 {{ color: #111827; border-bottom: 1px solid #e5e7eb; padding-bottom: 0.35rem; }}
    .banner {{ background: #f3f4f6; border-left: 4px solid #2563eb; padding: 0.9rem 1.1rem; margin: 1rem 0; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.65rem; border-radius: 4px; font-weight: 600; color: #fff; background: {'#dc2626' if result.verdict == 'MALWARE' else '#16a34a'}; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.92rem; }}
    th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.65rem; text-align: left; vertical-align: top; }}
    th {{ background: #f9fafb; }}
    code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 3px; font-size: 0.88em; }}
  </style>
</head>
<body>
  <h1>SpySense — Static Android Security Scan Report</h1>
  <p>Generated: {_esc(generated_at)} | Analysis Mode: <strong>Static Only (APK Never Executed)</strong></p>

  <div class="banner">
    <strong>Verdict:</strong> <span class="badge">{_esc(result.verdict)}</span>
    &nbsp;|&nbsp; <strong>Malware Probability Score:</strong> {result.prob_malware:.4f}
    &nbsp;|&nbsp; <strong>Risk Category:</strong> {_esc(result.risk_level)}
    <br /><small>Disclaimer: This is a machine-learning risk assessment based on static manifest and container features, not a security guarantee.</small>
  </div>

  <h2>1. Observed APK Metadata</h2>
  <table>
    <tbody>
      <tr><th>File Name</th><td>{_esc(meta.get('file_name'))}</td><th>Package Name</th><td><code>{_esc(meta.get('package_name'))}</code></td></tr>
      <tr><th>App Name</th><td>{_esc(meta.get('app_name'))}</td><th>Version</th><td>{_esc(meta.get('version_name'))} (code: {_esc(meta.get('version_code'))})</td></tr>
      <tr><th>Min / Target SDK</th><td>{_esc(meta.get('min_sdk'))} / {_esc(meta.get('target_sdk'))}</td><th>Components (Act/Svc/Rcv)</th><td>{_esc(meta.get('activities_count'))} / {_esc(meta.get('services_count'))} / {_esc(meta.get('receivers_count'))}</td></tr>
      <tr><th>Compressed Size (CFileSize)</th><td>{(meta.get('CFileSize') or 0):,} bytes</td><th>Uncompressed Size (UFileSize)</th><td>{(meta.get('UFileSize') or 0):,} bytes</td></tr>
      <tr><th>Files Inside APK</th><td>{(meta.get('FilesInsideAPK') or 0):,}</td><th>Unavailable Model Features</th><td>{len(result.unavailable_features)}</td></tr>
    </tbody>
  </table>

  <h2>2. Observed Declared Permissions ({len(result.declared_permissions)} total)</h2>
  <p><strong>Matched to 146-Permission Model Schema ({len(in_schema_perms)}):</strong><br />{perms_list}</p>
  <p><strong>Outside Model Schema ({len(outside_schema_perms)}):</strong><br />{outside_list}</p>

  <h2>3. Inferred Security Insights &amp; MITRE ATT&amp;CK Mobile Mappings</h2>
  {reasons_html}

  <h2>4. Known Limitations</h2>
  <ul>
    <li>Static analysis only: DEX bytecode, native libraries, and runtime behavior are not executed or inspected.</li>
    <li>Model trained on KronoDroid (2008–2016) and validated on 2017–2020 (93.18% accuracy, 8.17% FPR); newer Android permissions outside the 149-feature schema are not scored.</li>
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

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _pdf_safe("SpySense - AI Mobile Security Threat Analyzer"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(
        0,
        6,
        _pdf_safe(f"Static Android APK Scan Report | Generated: {generated_at} | Mode: Static Only (Never Executed)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(
        0,
        8,
        _pdf_safe(
            f"Verdict: {result.verdict}  |  Malware Score: {result.prob_malware:.4f}  |  Risk Level: {result.risk_level}"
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

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _pdf_safe("1. Observed APK Metadata"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    meta_lines = [
        f"File Name: {meta.get('file_name', 'N/A')}",
        f"Package Name: {meta.get('package_name', 'N/A')} | App Name: {meta.get('app_name', 'N/A')}",
        f"Version: {meta.get('version_name', 'N/A')} (code: {meta.get('version_code', 'N/A')})",
        f"Min SDK: {meta.get('min_sdk', 'N/A')} | Target SDK: {meta.get('target_sdk', 'N/A')}",
        f"Components (Act/Svc/Rcv): {meta.get('activities_count', 0)} / {meta.get('services_count', 0)} / {meta.get('receivers_count', 0)}",
        f"Sizes: CFileSize={(meta.get('CFileSize') or 0):,} B | UFileSize={(meta.get('UFileSize') or 0):,} B | FilesInsideAPK={(meta.get('FilesInsideAPK') or 0):,}",
        f"Unavailable Model Features: {len(result.unavailable_features)}",
    ]
    for line in meta_lines:
        pdf.cell(0, 6, _pdf_safe(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(
        0,
        8,
        _pdf_safe(f"2. Observed Declared Permissions ({len(result.declared_permissions)} total)"),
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

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _pdf_safe("3. Inferred Security Insights & MITRE ATT&CK Mobile Mappings"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    if result.reasons.empty:
        pdf.cell(0, 6, _pdf_safe("No active risk indicators found in the 149-feature schema."), new_x="LMARGIN", new_y="NEXT")
    else:
        for _, r in result.reasons.iterrows():
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5,
                _pdf_safe(
                    f"- {r['Feature']} (value={r['Value']}, importance={r['Importance']}): "
                    f"{r['Explanation']} [{r['MITRE ATT&CK Mobile']}]"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _pdf_safe("4. Feature Extraction Limitations"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        _pdf_safe(
            "- Static analysis only: DEX bytecode, native libraries, and runtime behavior are not executed or inspected.\n"
            "- Model trained on KronoDroid (2008-2016) and validated on 2017-2020 (93.18% accuracy, 8.17% FPR); "
            "post-2016 Android permissions outside the 149-feature schema are not scored."
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    return bytes(pdf.output())
