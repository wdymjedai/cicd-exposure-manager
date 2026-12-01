"""HTML and JSON report rendering."""

from __future__ import annotations

import html
import json
from collections import Counter

from .scanner import Finding, SEVERITIES


def render_json(findings: list[Finding]) -> str:
    return json.dumps(
        {"summary": dict(Counter(item.severity for item in findings)), "findings": [item.to_dict() for item in findings]},
        indent=2,
    )


def render_html(findings: list[Finding], target: str) -> str:
    counts = Counter(item.severity for item in findings)
    cards = "".join(
        f'<div class="card {severity}"><span>{severity.title()}</span><strong>{counts[severity]}</strong></div>'
        for severity in SEVERITIES
    )
    if findings:
        rows = "".join(
            "<tr>"
            f'<td><span class="badge {html.escape(item.severity)}">{html.escape(item.severity.upper())}</span></td>'
            f"<td><strong>{html.escape(item.title)}</strong><small>{html.escape(item.rule_id)}</small></td>"
            f"<td><code>{html.escape(item.file)}:{item.line}</code></td>"
            f"<td>{html.escape(item.description)}<br><small><b>Remediation:</b> {html.escape(item.remediation)}</small></td>"
            "</tr>"
            for item in findings
        )
    else:
        rows = '<tr><td colspan="4" class="empty">No findings. Keep reviewing changes and updating your checks.</td></tr>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CI/CD Exposure Report</title>
<style>
:root{{color-scheme:light;--ink:#172033;--muted:#667085;--line:#e4e7ec;--bg:#f5f7fb;--blue:#3157d5}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1120px;margin:48px auto;padding:0 24px}}header{{display:flex;justify-content:space-between;align-items:end;gap:24px;margin-bottom:28px}}
h1{{font-size:30px;margin:0 0 6px}}p{{color:var(--muted);margin:0}}.pill{{background:#e8edff;color:#2446b5;padding:7px 12px;border-radius:20px;font-size:13px;font-weight:650}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:22px 0}}.card{{background:white;border:1px solid var(--line);border-radius:12px;padding:16px;display:grid;gap:10px}}
.card span{{color:var(--muted);font-size:13px}}.card strong{{font-size:28px}}.critical strong{{color:#b42318}}.high strong{{color:#c4320a}}.medium strong{{color:#b54708}}.low strong{{color:#175cd3}}
section{{background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}}.section-head{{padding:18px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center}}
h2{{font-size:17px;margin:0}}.count{{color:var(--muted);font-size:13px}}table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:14px 18px;border-bottom:1px solid var(--line);vertical-align:top}}th{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;background:#fafbfc}}tr:last-child td{{border-bottom:0}}
td small{{display:block;color:var(--muted);margin-top:5px}}code{{font-size:12px;word-break:break-word}}.badge{{font-size:11px;font-weight:700;border-radius:20px;padding:4px 8px;white-space:nowrap}}.badge.critical{{background:#fee4e2;color:#b42318}}.badge.high{{background:#ffead5;color:#c4320a}}.badge.medium{{background:#fef0c7;color:#b54708}}.badge.low{{background:#d1e9ff;color:#175cd3}}.badge.info{{background:#eaecf0;color:#344054}}.empty{{padding:36px;text-align:center;color:var(--muted)}}
footer{{margin-top:18px;color:var(--muted);font-size:12px}}@media(max-width:760px){{main{{margin:24px auto}}header{{align-items:start;flex-direction:column}}.cards{{grid-template-columns:repeat(2,1fr)}}table,tbody,tr,td{{display:block}}thead{{display:none}}tr{{padding:12px;border-bottom:1px solid var(--line)}}td{{border:0;padding:5px 12px}}}}
</style>
</head>
<body><main>
<header><div><h1>CI/CD Exposure Report</h1><p>Defensive, local-only configuration checks</p></div><span class="pill">Target: {html.escape(target)}</span></header>
<div class="cards">{cards}</div>
<section><div class="section-head"><h2>Findings</h2><span class="count">{len(findings)} total</span></div>
<table><thead><tr><th>Severity</th><th>Check</th><th>Location</th><th>Details &amp; remediation</th></tr></thead><tbody>{rows}</tbody></table>
</section>
<footer>Generated locally. Possible credential values are never included in the report. Validate findings before making changes.</footer>
</main></body></html>"""
