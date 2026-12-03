"""Exports Compliance Reports into JSON, CSV, Markdown Executive Summary, and HTML Dashboard."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path
from typing import Dict

from gh_governance.governance.compliance import ComplianceReport


def export_compliance_reports(report: ComplianceReport, out_dir: str | Path) -> Dict[str, Path]:
    """Write JSON, CSV, Markdown summary, and standalone HTML compliance dashboard."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    json_path = out / "compliance-report.json"
    csv_path = out / "compliance-report.csv"
    md_path = out / "compliance-summary.md"
    html_path = out / "compliance-dashboard.html"

    payload = report.to_dict()
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # CSV export
    fields = [
        "control_id",
        "domain",
        "resource",
        "status",
        "severity",
        "current_value",
        "expected_value",
        "automated_remediation",
        "waiver_id",
        "remediation",
        "doc_url",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in payload["findings"]:
            writer.writerow({k: row.get(k) for k in fields})

    # Markdown executive summary
    s = payload["summary"]
    md_lines = [
        f"# GitHub Enterprise Compliance Summary — `{payload['enterprise']}`",
        "",
        f"- **Generated:** {payload['generated_at']}",
        f"- **Compliance Score:** **{s['compliance_score_percent']}%** ({s['passed']} passed, {s['waived']} waived, {s['failed']} failed of {s['total_controls']} controls)",
        f"- **Failed by Severity:** Critical: {s['failed_by_severity']['Critical']} | High: {s['failed_by_severity']['High']} | Medium: {s['failed_by_severity']['Medium']} | Low: {s['failed_by_severity']['Low']}",
        "",
        "| Control | Domain | Resource | Status | Severity | Current | Expected | Remediation |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in payload["findings"]:
        md_lines.append(
            f"| `{f['control_id']}` | {f['domain']} | `{f['resource']}` | **{f['status']}** | {f['severity']} | `{f['current_value']}` | `{f['expected_value']}` | {f['remediation']} |"
        )
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Standalone HTML compliance dashboard
    rows_html = []
    for f in payload["findings"]:
        badge_cls = "pass" if f["status"] == "PASS" else ("waived" if f["status"] == "WAIVED" else "fail")
        sev_cls = f["severity"].lower()
        rows_html.append(
            f"<tr><td><code>{html.escape(str(f['control_id']))}</code></td>"
            f"<td>{html.escape(str(f['domain']))}</td>"
            f"<td><code>{html.escape(str(f['resource']))}</code></td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(str(f['status']))}</span></td>"
            f"<td><span class='sev {sev_cls}'>{html.escape(str(f['severity']))}</span></td>"
            f"<td><code>{html.escape(str(f['current_value']))}</code></td>"
            f"<td><code>{html.escape(str(f['expected_value']))}</code></td>"
            f"<td>{html.escape(str(f['remediation']))}</td></tr>"
        )

    dashboard_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GitHub Enterprise Compliance Dashboard — {html.escape(payload['enterprise'])}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; margin: 0; padding: 28px; background: #f6f8fa; color: #1f2328; }}
  .header {{ background: linear-gradient(135deg, #0b2545, #005a9e); color: #fff; padding: 24px 28px; border-radius: 10px; margin-bottom: 20px; }}
  .header h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 16px; }}
  .card .num {{ font-size: 28px; font-weight: 700; color: #005a9e; }}
  .card .lbl {{ font-size: 12px; color: #57606a; text-transform: uppercase; letter-spacing: .04em; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d0d7de; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #eaeef2; text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; font-weight: 600; }}
  .badge {{ padding: 2px 8px; border-radius: 99px; font-weight: 600; font-size: 11px; }}
  .badge.pass {{ background: #dafbe1; color: #116329; }}
  .badge.fail {{ background: #ffebe9; color: #cf222e; }}
  .badge.waived {{ background: #fff8c5; color: #9a6700; }}
  .sev.critical {{ color: #cf222e; font-weight: 700; }}
  .sev.high {{ color: #bc4c00; font-weight: 700; }}
  .sev.medium {{ color: #9a6700; font-weight: 600; }}
</style>
</head>
<body>
  <div class="header">
    <h1>GitHub Enterprise Continuous Compliance Dashboard</h1>
    <div>Enterprise: <strong>{html.escape(payload['enterprise'])}</strong> &bull; Generated: {html.escape(payload['generated_at'])}</div>
  </div>
  <div class="cards">
    <div class="card"><div class="lbl">Compliance Score</div><div class="num">{s['compliance_score_percent']}%</div></div>
    <div class="card"><div class="lbl">Passed</div><div class="num" style="color:#116329">{s['passed']}</div></div>
    <div class="card"><div class="lbl">Failed</div><div class="num" style="color:#cf222e">{s['failed']}</div></div>
    <div class="card"><div class="lbl">Critical / High</div><div class="num" style="color:#bc4c00">{s['failed_by_severity']['Critical']} / {s['failed_by_severity']['High']}</div></div>
    <div class="card"><div class="lbl">Waived</div><div class="num" style="color:#9a6700">{s['waived']}</div></div>
  </div>
  <table>
    <thead><tr><th>Control</th><th>Domain</th><th>Resource</th><th>Status</th><th>Severity</th><th>Current</th><th>Expected</th><th>Remediation</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>
"""
    html_path.write_text(dashboard_html, encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "markdown": md_path, "html": html_path}
