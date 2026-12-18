import csv
import html
import json
from pathlib import Path
from typing import Any, Dict, List


def export_timeline_csv(timeline: List[Dict[str, Any]], output_path: str) -> str:
    """Export chronological timeline list to a UTF-8 CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp_utc",
        "browser",
        "profile_name",
        "artefact_type",
        "summary",
        "source_file",
        "source_sha256",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in timeline:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    return str(path.resolve())


def export_analysis_json(analysis_bundle: Dict[str, Any], output_path: str) -> str:
    """Write complete analysis summary bundle to JSON."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(analysis_bundle, indent=2), encoding="utf-8")
    return str(path.resolve())


def export_html_summary(
    report: Dict[str, Any],
    analysis_bundle: Dict[str, Any],
    output_path: str,
) -> str:
    """Generate a clean, self-contained HTML forensic report."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    case_id = html.escape(str(report.get("case_id", "UNKNOWN")))
    os_info = report.get("system_profile", {}).get("os_info", {})
    machine = report.get("system_profile", {}).get("machine_info", {})
    ctx = report.get("system_profile", {}).get("runtime_context", {})

    top_domains = analysis_bundle.get("site_summary", {}).get("top_domains", [])
    domain_rows = "\n".join(
        f"<tr><td>{html.escape(d['domain'])}</td><td>{d['visits']}</td></tr>"
        for d in top_domains
    )

    anomalies = analysis_bundle.get("anomalies", [])
    anomaly_rows = "\n".join(
        f"<tr><td>{html.escape(a.get('severity', ''))}</td>"
        f"<td>{html.escape(a.get('category', ''))}</td>"
        f"<td>{html.escape(a.get('description', ''))}</td></tr>"
        for a in anomalies[:50]
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Forensic Report - {case_id}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #1f2937; }}
  h1, h2 {{ color: #111827; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0 24px; }}
  th, td {{ border: 1px solid #d1d5db; padding: 8px 10px; text-align: left; font-size: 14px; }}
  th {{ background: #f3f4f6; }}
  .meta {{ background: #f9fafb; padding: 12px 16px; border: 1px solid #e5e7eb; border-radius: 6px; }}
</style>
</head>
<body>
  <h1>Browser Forensics Report &mdash; {case_id}</h1>
  <div class="meta">
    <p><strong>OS / Build:</strong> {html.escape(str(os_info.get('os_edition', '')))} (Build {html.escape(str(os_info.get('windows_build', '')))})</p>
    <p><strong>Hostname:</strong> {html.escape(str(machine.get('hostname', '')))}</p>
    <p><strong>Collection (UTC):</strong> {html.escape(str(ctx.get('collection_start_utc', '')))} &rarr; {html.escape(str(ctx.get('collection_end_utc', '')))}</p>
    <p><strong>Browsers Detected:</strong> {report.get('browsers_detected', 0)} | <strong>Parsed Records:</strong> {report.get('parsed_records_count', 0)}</p>
  </div>

  <h2>Top Visited Domains</h2>
  <table>
    <thead><tr><th>Domain</th><th>Visits</th></tr></thead>
    <tbody>{domain_rows or '<tr><td colspan="2">No domain data</td></tr>'}</tbody>
  </table>

  <h2>Anomalies &amp; Limitations (Indicators Requiring Corroboration)</h2>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Description</th></tr></thead>
    <tbody>{anomaly_rows or '<tr><td colspan="3">No indicators flagged</td></tr>'}</tbody>
  </table>
</body>
</html>"""

    path.write_text(doc, encoding="utf-8")
    return str(path.resolve())
