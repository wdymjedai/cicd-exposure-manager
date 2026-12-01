"""HTML dashboard and JSON report rendering."""

from __future__ import annotations

import html
import json
from collections import Counter
from urllib.parse import quote

from .scanner import Finding, SEVERITIES


def _report_data(findings: list[Finding]) -> dict[str, object]:
    return {
        "summary": {
            "total": len(findings),
            "files": len({finding.file for finding in findings}),
            "rules": len({finding.rule_id for finding in findings}),
            "by_severity": {severity: sum(item.severity == severity for item in findings) for severity in SEVERITIES},
        },
        "findings": [item.to_dict() for item in findings],
    }


def render_json(findings: list[Finding]) -> str:
    return json.dumps(_report_data(findings), indent=2)


def render_sarif(findings: list[Finding]) -> str:
    level_by_severity = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rule_ids = sorted({finding.rule_id for finding in findings})
    rules_by_id = {
        rule_id: next(finding for finding in findings if finding.rule_id == rule_id)
        for rule_id in rule_ids
    }
    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description},
            "help": {"text": finding.remediation},
            "defaultConfiguration": {
                "level": level_by_severity[finding.severity],
            },
        }
        for rule_id, finding in rules_by_id.items()
    ]
    results = [
        {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_ids.index(finding.rule_id),
            "level": level_by_severity[finding.severity],
            "message": {"text": f"{finding.title}: {finding.description}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(finding.file, safe="/-._~")},
                        "region": {"startLine": finding.line},
                    }
                }
            ],
            "properties": {"severity": finding.severity},
        }
        for finding in findings
    ]
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CI/CD Exposure Manager",
                            "informationUri": "https://github.com/wdymjedai/cicd-exposure-manager",
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "properties": {"summary": _report_data(findings)["summary"]},
                }
            ],
        },
        indent=2,
    )


def render_html(findings: list[Finding], target: str) -> str:
    counts = Counter(item.severity for item in findings)
    cards = "".join(
        f'<button class="metric-card {severity}" type="button" data-filter="{severity}" '
        f'aria-pressed="false" aria-label="Filter by {severity} severity">'
        f'<span>{severity.title()}</span><strong>{counts[severity]}</strong></button>'
        for severity in SEVERITIES
    )
    if findings:
        rows = "".join(
            f'<tr data-severity="{html.escape(item.severity, quote=True)}" '
            f'data-title="{html.escape(item.title, quote=True)}" '
            f'data-file="{html.escape(item.file, quote=True)}" '
            f'data-rule="{html.escape(item.rule_id, quote=True)}">'
            f'<td><span class="badge {html.escape(item.severity, quote=True)}">{html.escape(item.severity.upper())}</span></td>'
            f"<td><strong>{html.escape(item.title)}</strong><small>{html.escape(item.rule_id)}</small></td>"
            f'<td><code>{html.escape(item.file)}:{item.line}</code></td>'
            f"<td>{html.escape(item.description)}<br><small><b>Remediation:</b> {html.escape(item.remediation)}</small></td>"
            "</tr>"
            for item in findings
        )
    else:
        rows = ""

    report_data = json.dumps(_report_data(findings), separators=(",", ":")).replace("<", "\\u003c")
    file_count = len({finding.file for finding in findings})
    rule_count = len({finding.rule_id for finding in findings})
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>CI/CD Exposure Dashboard</title>
<style>
:root{{--ink:#172033;--muted:#667085;--line:#e4e7ec;--bg:#f4f6fb;--blue:#3157d5;--surface:#fff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
button,input{{font:inherit}}main{{max-width:1180px;margin:42px auto;padding:0 24px}}
header{{display:flex;justify-content:space-between;align-items:end;gap:24px;margin-bottom:26px}}.eyebrow{{font-size:12px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--blue)}}
h1{{font-size:30px;letter-spacing:-.03em;margin:4px 0}}p{{color:var(--muted);margin:0}}.pill{{background:#e8edff;color:#2446b5;padding:7px 12px;border-radius:20px;font-size:13px;font-weight:650;max-width:48%;overflow-wrap:anywhere}}
.summary{{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 18px}}.summary-chip{{background:var(--surface);border:1px solid var(--line);border-radius:9px;padding:8px 12px;color:var(--muted);font-size:13px}}.summary-chip b{{color:var(--ink);margin-right:4px}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0 22px}}.metric-card{{text-align:left;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:12px;padding:15px 16px;display:grid;gap:8px;cursor:pointer;transition:border-color .15s,box-shadow .15s}}
.metric-card:hover,.metric-card[aria-pressed="true"]{{border-color:var(--blue);box-shadow:0 0 0 2px #3157d51a}}.metric-card span{{color:var(--muted);font-size:13px}}.metric-card strong{{font-size:27px;line-height:1.2}}.critical strong{{color:#b42318}}.high strong{{color:#c4320a}}.medium strong{{color:#b54708}}.low strong{{color:#175cd3}}
section{{background:var(--surface);border:1px solid var(--line);border-radius:12px;overflow:hidden}}.section-head{{padding:17px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:16px}}
h2{{font-size:17px;margin:0}}.section-tools{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;justify-content:end}}.count{{color:var(--muted);font-size:13px;white-space:nowrap}}
.search{{width:min(310px,50vw);border:1px solid #d0d5dd;border-radius:8px;padding:8px 11px;color:var(--ink);outline:none}}.search:focus{{border-color:var(--blue);box-shadow:0 0 0 3px #3157d51c}}
.tool-button{{background:white;border:1px solid #d0d5dd;border-radius:8px;padding:8px 11px;color:var(--ink);cursor:pointer;text-decoration:none;font-size:13px}}.tool-button:hover{{background:#f8f9fc}}
.table-wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:14px 18px;border-bottom:1px solid var(--line);vertical-align:top}}th{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;background:#fafbfc;white-space:nowrap}}tr:last-child td{{border-bottom:0}}td small{{display:block;color:var(--muted);margin-top:5px}}code{{font-size:12px;overflow-wrap:anywhere}}
.sort-button{{border:0;background:transparent;color:inherit;font:inherit;font-weight:700;text-transform:inherit;letter-spacing:inherit;padding:0;cursor:pointer}}.sort-button:hover{{color:var(--blue)}}
.badge{{font-size:11px;font-weight:700;border-radius:20px;padding:4px 8px;white-space:nowrap}}.badge.critical{{background:#fee4e2;color:#b42318}}.badge.high{{background:#ffead5;color:#c4320a}}.badge.medium{{background:#fef0c7;color:#b54708}}.badge.low{{background:#d1e9ff;color:#175cd3}}.badge.info{{background:#eaecf0;color:#344054}}
.empty{{padding:34px;text-align:center;color:var(--muted)}}.empty strong{{display:block;color:var(--ink);margin-bottom:4px}}footer{{margin-top:16px;color:var(--muted);font-size:12px}}
.sr-only{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}}
@media(max-width:760px){{main{{margin:24px auto}}header{{align-items:start;flex-direction:column}}.pill{{max-width:100%}}.cards{{grid-template-columns:repeat(2,1fr)}}.section-head{{align-items:start;flex-direction:column}}.section-tools{{justify-content:start;width:100%}}.search{{width:100%;max-width:none}}th,td{{padding:11px 12px}}}}
</style>
</head>
<body><main>
<header><div><div class="eyebrow">Local security analysis</div><h1>CI/CD Exposure Dashboard</h1><p>Review configuration findings and prioritize remediation.</p></div><span class="pill">Target: {html.escape(target)}</span></header>
<div class="summary" aria-label="Scan summary"><span class="summary-chip"><b>{len(findings)}</b> findings</span><span class="summary-chip"><b>{file_count}</b> affected files</span><span class="summary-chip"><b>{rule_count}</b> rules triggered</span></div>
<div class="cards" aria-label="Filter by severity">{cards}</div>
<section aria-labelledby="findings-heading"><div class="section-head"><h2 id="findings-heading">Findings</h2>
<div class="section-tools"><label class="sr-only" for="finding-search">Search findings</label><input id="finding-search" class="search" type="search" placeholder="Search title, file, rule, details…" autocomplete="off">
<button id="clear-filters" class="tool-button" type="button">Clear filters</button><button id="download-json" class="tool-button" type="button">Download JSON</button>
<span id="visible-count" class="count" aria-live="polite">Showing {len(findings)} of {len(findings)}</span></div></div>
<div class="table-wrap"><table id="findings-table"><thead><tr><th><button class="sort-button" type="button" data-sort="severity">Severity ↕</button></th><th><button class="sort-button" type="button" data-sort="title">Check ↕</button></th><th><button class="sort-button" type="button" data-sort="file">Location ↕</button></th><th>Details &amp; remediation</th></tr></thead><tbody id="findings-body">{rows}</tbody></table>
<div id="empty-state" class="empty" {"hidden" if findings else ""}><strong>{"No matching findings" if findings else "No findings detected"}</strong><span>{"Try another search or clear the active filters." if findings else "Your checked files have no findings from the current rule set."}</span></div>
</div></section>
<footer>Generated locally. Possible credential values are never included in this report. Checks are heuristic; validate findings before changing configurations.</footer>
</main>
<script id="report-data" type="application/json">{report_data}</script>
<script>
(() => {{
  const body = document.getElementById("findings-body");
  const rows = Array.from(body.querySelectorAll("tr"));
  const search = document.getElementById("finding-search");
  const count = document.getElementById("visible-count");
  const empty = document.getElementById("empty-state");
  const cards = Array.from(document.querySelectorAll("[data-filter]"));
  let activeSeverity = "";
  let sortKey = "";
  let sortDirection = 1;

  function applyFilters() {{
    const query = search.value.trim().toLocaleLowerCase();
    let visible = 0;
    for (const row of rows) {{
      const matchesSeverity = !activeSeverity || row.dataset.severity === activeSeverity;
      const matchesQuery = !query || row.textContent.toLocaleLowerCase().includes(query);
      const show = matchesSeverity && matchesQuery;
      row.hidden = !show;
      if (show) visible += 1;
    }}
    count.textContent = `Showing ${{visible}} of ${{rows.length}}`;
    empty.hidden = visible !== 0;
    empty.querySelector("strong").textContent = rows.length === 0 ? "No findings detected" : "No matching findings";
    empty.querySelector("span").textContent = rows.length === 0
      ? "Your checked files have no findings from the current rule set."
      : "Try another search or clear the active filters.";
  }}

  for (const card of cards) {{
    card.addEventListener("click", () => {{
      activeSeverity = activeSeverity === card.dataset.filter ? "" : card.dataset.filter;
      for (const item of cards) item.setAttribute("aria-pressed", String(item.dataset.filter === activeSeverity));
      applyFilters();
    }});
  }}
  search.addEventListener("input", applyFilters);
  document.getElementById("clear-filters").addEventListener("click", () => {{
    activeSeverity = "";
    search.value = "";
    for (const card of cards) card.setAttribute("aria-pressed", "false");
    applyFilters();
    search.focus();
  }});
  for (const button of document.querySelectorAll("[data-sort]")) {{
    button.addEventListener("click", () => {{
      const key = button.dataset.sort;
      sortDirection = sortKey === key ? -sortDirection : 1;
      sortKey = key;
      const severityOrder = {{critical: 0, high: 1, medium: 2, low: 3, info: 4}};
      rows.sort((a, b) => {{
        const left = key === "severity" ? severityOrder[a.dataset.severity] : a.dataset[key].toLocaleLowerCase();
        const right = key === "severity" ? severityOrder[b.dataset.severity] : b.dataset[key].toLocaleLowerCase();
        return (left < right ? -1 : left > right ? 1 : 0) * sortDirection;
      }});
      for (const row of rows) body.appendChild(row);
    }});
  }}
  document.getElementById("download-json").addEventListener("click", () => {{
    const data = document.getElementById("report-data").textContent;
    const url = URL.createObjectURL(new Blob([data], {{type: "application/json"}}));
    const link = document.createElement("a");
    link.href = url;
    link.download = "exposure-report.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }});
  applyFilters();
}})();
</script>
</body></html>"""
