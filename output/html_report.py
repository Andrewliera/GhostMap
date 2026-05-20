"""
HTML dashboard renderer.

Reads a GhostMap scan output dict and produces a single self-contained
HTML file. No external dependencies — opens in any browser, including
offline. System monospace, dark theme, severity-colored, no Google Fonts
or external CSS.

Usage:
    from output.html_report import render
    html = render(scan_output)
"""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any, Dict

from output.bounty_report import build_workflow


_SEV_CLASS = {
    "CRITICAL": "sev-high",
    "HIGH": "sev-high",
    "MEDIUM": "sev-med",
    "LOW": "sev-low",
    "INFO": "sev-info",
}

_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _esc(s: Any) -> str:
    if s is None:
        return ""
    return html.escape(str(s), quote=True)


def _sev_class(sev: str) -> str:
    return _SEV_CLASS.get((sev or "").upper(), "sev-info")


# ---- sections ------------------------------------------------------------


def _render_header(scan: Dict[str, Any]) -> str:
    risk = scan.get("risk_summary") or {}
    scope = scan.get("scope") or {}
    pages = scan.get("pages") or []
    seed = pages[0].get("url") if pages else "(no target)"

    grade = risk.get("grade", "INFO")
    return f"""
<header>
  <div class="hdr-top">
    <h1>GhostMap</h1>
    <div class="grade {_sev_class(grade)}">{_esc(grade)}<span class="score">score {_esc(risk.get('score', 0))}</span></div>
  </div>
  <div class="target">{_esc(seed)}</div>
  <div class="hdr-meta">
    <span>scope: <strong>{_esc(scope.get('program') or 'permissive')}</strong></span>
    <span>platform: <strong>{_esc(scope.get('platform') or '—')}</strong></span>
    <span>pages: <strong>{len(pages)}</strong></span>
    <span>findings: <strong>{risk.get('finding_count', 0)}</strong></span>
    <span>priority endpoints: <strong>{risk.get('priority_endpoint_count', 0)}</strong></span>
    <span>attack paths: <strong>{risk.get('attack_path_count', 0)}</strong></span>
  </div>
</header>
"""


def _render_search() -> str:
    return """
<div class="search">
  <input id="filter" type="text" placeholder="filter by URL substring..." autocomplete="off"/>
</div>
"""




def _render_workflow(scan: Dict[str, Any]) -> str:
    workflow = build_workflow(scan)
    items = workflow.get("items") or []
    if not items:
        return _empty("Bug Bounty Workflow")

    rows = []
    for item in items[:20]:
        sev = item.get("severity", "INFO")
        target = item.get("target", "")
        status = item.get("status", "")
        verification_status = item.get("verification_status", "candidate")
        confidence = item.get("confidence", "")
        item_id = item.get("id", "")
        title = item.get("title", "")
        evidence = item.get("evidence") or []
        bundles = item.get("evidence_bundles") or []
        tests = item.get("recommended_tests") or []
        evidence_html = "".join(f"<li>{_esc(e)}</li>" for e in evidence[:6])
        bundle_html = "".join(
            f"<li>{_esc(b.get('id'))}: {_esc(b.get('label'))} "
            f"({_esc('request' if b.get('request') else '')}{_esc('/' if b.get('request') and b.get('response') else '')}{_esc('response' if b.get('response') else '')})</li>"
            for b in bundles[:6]
        )
        test_html = "".join(f"<li>{_esc(t)}</li>" for t in tests[:6])
        details = "".join([
            f'<div class="lbl">workflow status</div><div class="muted">{_esc(status)}</div>',
            f'<div class="lbl">verification status</div><div class="muted">{_esc(verification_status)}</div>',
            f'<div class="lbl">evidence</div><ul>{evidence_html}</ul>' if evidence_html else "",
            f'<div class="lbl">attached evidence bundles</div><ul>{bundle_html}</ul>' if bundle_html else "",
            f'<div class="lbl">verification checklist</div><ul>{test_html}</ul>' if test_html else "",
        ])
        rows.append(f"""
<details class="row" data-search="{_esc((target + ' ' + status + ' ' + title).lower())}" open>
  <summary>
    <span class="pill {_sev_class(sev)}">{_esc(sev)}</span>
    <span class="score">{_esc(item_id)}</span>
    <span class="tag">{_esc(confidence)}</span>
    <span class="tag">{_esc(status)}</span>
    <span class="tag">verify: {_esc(verification_status)}</span>
    <span class="url">{_esc(target)}</span>
  </summary>
  <div class="details">{details}</div>
</details>""")

    return _section("Bug Bounty Workflow", len(items), "".join(rows))

def _render_exploit_view(scan: Dict[str, Any]) -> str:
    items = scan.get("exploit_view") or []
    if not items:
        return _empty("Exploit View")

    rows = []
    for item in items[:50]:
        sev = item.get("severity", "INFO")
        score = item.get("score", 0)
        entry = item.get("entry", "")
        method = item.get("method", "")
        target = item.get("target", "")
        confidence = item.get("confidence", "")
        reportability = item.get("reportability", "")
        reasons = item.get("reasons") or []
        evidence = item.get("evidence") or []
        reason_html = "".join(f"<li>{_esc(r)}</li>" for r in reasons)
        evidence_html = "".join(f"<li>{_esc(e)}</li>" for e in evidence)
        details = "".join([
            f'<div class="lbl">reportability</div><div class="muted">{_esc(reportability)}</div>' if reportability else "",
            f'<div class="lbl">evidence</div><ul>{evidence_html}</ul>' if evidence_html else "",
            f'<div class="lbl">reasons</div><ul>{reason_html}</ul>' if reason_html else "",
        ])
        rows.append(f"""
<details class="row" data-search="{_esc((entry + ' ' + target + ' ' + reportability).lower())}" open>
  <summary>
    <span class="pill {_sev_class(sev)}">{_esc(sev)}</span>
    <span class="score">{_esc(score)}</span>
    <span class="tag">{_esc(confidence)}</span>
    <span class="method">{_esc(method)}</span>
    <span class="url">{_esc(entry)}</span>
    <span class="arrow">→</span>
    <span class="url">{_esc(target)}</span>
  </summary>
  <div class="details">{details}</div>
</details>""")

    return _section("Exploit View", len(items), "".join(rows))


def _render_priority(scan: Dict[str, Any]) -> str:
    endpoints = scan.get("prioritized_endpoints") or []
    if not endpoints:
        return _empty("Priority Endpoints")

    rows = []
    for ep in endpoints[:50]:
        url = ep.get("url", "")
        score = ep.get("score", 0)
        classification = ep.get("classification", "")
        status = ep.get("status", "")
        reasons = ep.get("reasons") or []
        params = [p for p in (ep.get("params") or []) if p.get("kind") != "generic"]

        details_html = ""
        if reasons or params:
            r_html = "".join(f"<li>{_esc(r)}</li>" for r in reasons)
            p_html = "".join(
                f'<div class="p"><span class="p-name">{_esc(p.get("name"))}</span> '
                f'<span class="p-kind">({_esc(p.get("kind"))})</span> = '
                f'<span class="p-val">{_esc(p.get("value_preview"))}</span></div>'
                for p in params
            )
            details_html = (
                f'<div class="details">'
                f'{f"<ul>{r_html}</ul>" if r_html else ""}'
                f'{p_html}'
                f'</div>'
            )

        rows.append(f"""
<details class="row" data-search="{_esc(url.lower())}">
  <summary>
    <span class="score">{_esc(score)}</span>
    <span class="tag">{_esc(classification)}</span>
    <span class="tag status">{_esc(status)}</span>
    <span class="url">{_esc(url)}</span>
  </summary>
  {details_html}
</details>""")

    return _section("Priority Endpoints", len(endpoints), "".join(rows))


def _render_idor(scan: Dict[str, Any]) -> str:
    idor = scan.get("idor_results") or []
    auto_tests = scan.get("idor_auto_tests") or []
    if not idor and not auto_tests:
        return _empty("IDOR Candidates")

    auto_by_url = {t.get("url"): t for t in auto_tests if t.get("url")}

    rows = []
    for c in idor:
        url = c.get("url", "")
        sev = c.get("severity", "INFO")
        conf = c.get("confidence", "")
        ctype = c.get("type", "")
        evidence = c.get("evidence") or []
        recommended = c.get("recommended_tests") or []
        params = c.get("params") or []

        ev_html = "".join(f"<li>{_esc(e)}</li>" for e in evidence)
        rec_html = "".join(f"<li>{_esc(r)}</li>" for r in recommended)
        p_html = "".join(
            f'<div class="p"><span class="p-name">{_esc(p.get("name"))}</span> '
            f'<span class="p-kind">({_esc(p.get("kind"))})</span> = '
            f'<span class="p-val">{_esc(p.get("value_preview"))}</span></div>'
            for p in params
        )

        auto_html = ""
        auto = auto_by_url.get(url)
        if auto:
            if auto.get("skipped"):
                auto_html = (
                    f'<div class="auto skipped">'
                    f'<strong>auto-test SKIPPED:</strong> {_esc(auto.get("reason"))}'
                    f'</div>'
                )
            else:
                v = auto.get("verdict") or {}
                checks = auto.get("checks") or []
                ck_html = "".join(
                    f'<div class="check"><strong>{_esc(ck.get("test"))}</strong> '
                    f'({_esc(ck.get("param"))}) → {_esc(ck.get("result"))}'
                    f'<div class="muted">{_esc(ck.get("meaning"))}</div></div>'
                    for ck in checks
                )
                auto_html = (
                    f'<div class="auto">'
                    f'<strong>verdict:</strong> {_esc(v.get("verdict"))} '
                    f'<span class="muted">({_esc(v.get("confidence"))})</span>'
                    f'<div class="muted">{_esc(v.get("reason"))}</div>'
                    f'{ck_html}</div>'
                )

        details_inner = "".join([
            p_html,
            f'<div class="lbl">evidence</div><ul>{ev_html}</ul>' if ev_html else "",
            f'<div class="lbl">recommended tests</div><ul>{rec_html}</ul>' if rec_html else "",
            auto_html,
        ])

        rows.append(f"""
<details class="row" data-search="{_esc(url.lower())}" open>
  <summary>
    <span class="pill {_sev_class(sev)}">{_esc(sev)}</span>
    <span class="tag">{_esc(conf)}</span>
    <span class="tag">{_esc(ctype)}</span>
    <span class="url">{_esc(url)}</span>
  </summary>
  <div class="details">{details_inner}</div>
</details>""")

    return _section("IDOR Candidates", len(idor), "".join(rows))


def _render_paths(scan: Dict[str, Any]) -> str:
    paths = [p for p in (scan.get("attack_paths") or []) if p.get("severity") != "INFO"]
    if not paths:
        return _empty("Attack Paths")

    rows = []
    for p in paths[:50]:
        sev = p.get("severity", "INFO")
        method = p.get("method", "")
        entry = p.get("entry", "")
        target = p.get("target", "")
        rows.append(f"""
<div class="row flat" data-search="{_esc((entry + ' ' + target).lower())}">
  <span class="pill {_sev_class(sev)}">{_esc(sev)}</span>
  <span class="method">{_esc(method)}</span>
  <span class="url">{_esc(entry)}</span>
  <span class="arrow">→</span>
  <span class="url">{_esc(target)}</span>
</div>""")

    return _section("Attack Paths", len(paths), "".join(rows))


def _render_findings(scan: Dict[str, Any]) -> str:
    findings = scan.get("findings") or []
    if not findings:
        return _empty("Findings")

    findings_sorted = sorted(
        findings,
        key=lambda f: _SEV_ORDER.get((f.get("severity") or "").upper(), 0),
        reverse=True,
    )

    rows = []
    for f in findings_sorted[:200]:
        sev = f.get("severity", "INFO")
        ftype = f.get("type", "")
        url = f.get("url", "")
        rows.append(f"""
<div class="row flat" data-search="{_esc((url + ' ' + ftype).lower())}">
  <span class="pill {_sev_class(sev)}">{_esc(sev)}</span>
  <span class="tag">{_esc(ftype)}</span>
  <span class="url">{_esc(url)}</span>
</div>""")

    extra = ""
    if len(findings_sorted) > 200:
        extra = f'<div class="more">... and {len(findings_sorted) - 200} more (truncated)</div>'

    return _section("Findings", len(findings_sorted), "".join(rows) + extra)


def _render_discoveries(scan: Dict[str, Any]) -> str:
    discovery = scan.get("discovery") or {}
    items = discovery.get("discoveries") or []
    if not items:
        return ""  # discoveries are optional; skip if empty

    rows = []
    for d in items:
        conf = d.get("confidence", "")
        score = d.get("evidence_score", 0)
        url = d.get("url", "")
        ev = d.get("evidence") or []
        ev_html = "".join(f"<li>{_esc(e)}</li>" for e in ev)
        rows.append(f"""
<details class="row" data-search="{_esc(url.lower())}">
  <summary>
    <span class="pill {_sev_class(conf)}">{_esc(conf)}</span>
    <span class="score">{_esc(score)}</span>
    <span class="url">{_esc(url)}</span>
  </summary>
  <div class="details"><ul>{ev_html}</ul></div>
</details>""")

    return _section("Hidden Discoveries", len(items), "".join(rows))


def _render_footer(scan: Dict[str, Any]) -> str:
    scope = scan.get("scope") or {}
    skipped = scope.get("skipped_out_of_scope") or []
    loaded_from = scope.get("loaded_from") or "permissive (no scope file)"
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    skipped_block = ""
    if skipped:
        items = "".join(
            f'<li><span class="url">{_esc(s.get("url"))}</span> '
            f'<span class="muted">{_esc(s.get("reason"))}</span></li>'
            for s in skipped[:50]
        )
        more = f'<div class="muted">... and {len(skipped) - 50} more</div>' if len(skipped) > 50 else ""
        skipped_block = f"""
<details class="footer-detail">
  <summary>{len(skipped)} URLs skipped as out-of-scope</summary>
  <ul>{items}</ul>{more}
</details>"""

    return f"""
<footer>
  <div>scope: <span class="mono">{_esc(loaded_from)}</span></div>
  <div>generated: <span class="mono">{_esc(generated)}</span></div>
  {skipped_block}
</footer>
"""


def _section(title: str, count: int, body: str) -> str:
    return f"""
<section>
  <h2>{_esc(title)} <span class="count">{count}</span></h2>
  <div class="rows">{body}</div>
</section>
"""


def _empty(title: str) -> str:
    return f"""
<section>
  <h2>{_esc(title)} <span class="count">0</span></h2>
  <div class="empty">No items.</div>
</section>
"""


# ---- CSS + JS ------------------------------------------------------------


_CSS = """
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: #0d1117;
  color: #e6edf3;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 13px;
  line-height: 1.5;
}
main { max-width: 1200px; margin: 0 auto; padding: 24px 20px 60px; }

/* Header */
header {
  background: #161b22;
  border: 1px solid #30363d;
  border-radius: 4px;
  padding: 18px 22px;
  margin-bottom: 18px;
}
.hdr-top {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  margin-bottom: 8px;
}
.hdr-top h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  letter-spacing: 0.04em;
}
.grade {
  font-size: 22px;
  font-weight: 700;
  padding: 2px 12px;
  border-radius: 3px;
  border: 1px solid currentColor;
}
.grade .score {
  font-size: 11px;
  font-weight: 400;
  color: #7d8590;
  margin-left: 10px;
}
.target {
  font-size: 14px;
  color: #79c0ff;
  word-break: break-all;
  margin-bottom: 10px;
}
.hdr-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 11px;
  color: #7d8590;
}
.hdr-meta strong { color: #e6edf3; font-weight: 600; }

/* Search */
.search { position: sticky; top: 0; z-index: 10; background: #0d1117; padding: 8px 0; margin-bottom: 14px; }
#filter {
  width: 100%;
  padding: 9px 12px;
  background: #161b22;
  border: 1px solid #30363d;
  border-radius: 3px;
  color: #e6edf3;
  font: inherit;
  outline: none;
}
#filter:focus { border-color: #58a6ff; }

/* Sections */
section { margin-bottom: 22px; }
h2 {
  font-size: 13px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.1em;
  margin: 0 0 10px;
  color: #e6edf3;
  border-left: 3px solid #58a6ff;
  padding-left: 10px;
}
h2 .count { color: #7d8590; font-weight: 400; letter-spacing: normal; text-transform: none; margin-left: 6px; font-size: 11px; }
.empty { color: #7d8590; padding: 10px 14px; background: #161b22; border: 1px dashed #30363d; border-radius: 3px; font-size: 12px; }

/* Rows */
.rows { display: flex; flex-direction: column; gap: 3px; }
.row {
  background: #161b22;
  border: 1px solid #21262d;
  border-radius: 3px;
  transition: border-color 0.1s;
}
.row:hover { border-color: #30363d; }
.row > summary, .row.flat {
  list-style: none;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 7px 12px;
  flex-wrap: wrap;
  user-select: none;
}
.row.flat { cursor: default; }
.row > summary::-webkit-details-marker { display: none; }
.row > summary::before {
  content: "▸";
  color: #7d8590;
  font-size: 9px;
  width: 9px;
  flex-shrink: 0;
  transition: transform 0.1s;
}
details[open] > summary::before { transform: rotate(90deg); }

.url { font-size: 12px; word-break: break-all; flex: 1; min-width: 200px; }
.score {
  background: #1c2128;
  border: 1px solid #30363d;
  border-radius: 3px;
  padding: 1px 7px;
  font-size: 11px;
  font-weight: 600;
  color: #79c0ff;
  flex-shrink: 0;
  font-variant-numeric: tabular-nums;
}
.pill {
  padding: 1px 7px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.06em;
  border: 1px solid currentColor;
  flex-shrink: 0;
}
.tag {
  color: #7d8590;
  font-size: 11px;
  background: #1c2128;
  padding: 1px 6px;
  border-radius: 3px;
  flex-shrink: 0;
}
.tag.status { color: #79c0ff; }
.method { color: #58a6ff; font-weight: 600; font-size: 11px; flex-shrink: 0; }
.arrow { color: #7d8590; flex-shrink: 0; }

/* Severity colors */
.sev-high { color: #ff5f56; background: rgba(255, 95, 86, 0.08); }
.sev-med  { color: #ffaa3c; background: rgba(255, 170, 60, 0.08); }
.sev-low  { color: #f1e05a; background: rgba(241, 224, 90, 0.06); }
.sev-info { color: #6e7681; background: rgba(110, 118, 129, 0.08); }

.grade.sev-high { color: #ff5f56; }
.grade.sev-med  { color: #ffaa3c; }
.grade.sev-low  { color: #f1e05a; }
.grade.sev-info { color: #6e7681; }

/* Details */
.details {
  padding: 10px 16px 12px 32px;
  border-top: 1px dashed #21262d;
  background: rgba(0, 0, 0, 0.15);
}
.details ul { margin: 4px 0; padding-left: 18px; color: #7d8590; font-size: 12px; }
.details li { margin: 2px 0; }
.lbl {
  color: #7d8590;
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  margin-top: 8px;
}
.p {
  font-size: 11px;
  background: rgba(0, 0, 0, 0.2);
  border-left: 2px solid #30363d;
  padding: 3px 8px;
  margin: 2px 0;
}
.p-name { color: #79c0ff; font-weight: 600; }
.p-kind { color: #7d8590; }
.p-val { word-break: break-all; }

/* Auto-test block */
.auto {
  margin-top: 10px;
  padding: 8px 10px;
  background: rgba(88, 166, 255, 0.05);
  border: 1px solid rgba(88, 166, 255, 0.2);
  border-radius: 3px;
  font-size: 12px;
}
.auto.skipped {
  background: rgba(255, 170, 60, 0.05);
  border-color: rgba(255, 170, 60, 0.2);
}
.check {
  margin-top: 6px;
  padding: 5px 8px;
  background: rgba(0, 0, 0, 0.2);
  border-radius: 3px;
  font-size: 11px;
}
.muted { color: #7d8590; font-size: 11px; }
.more { color: #7d8590; font-size: 11px; padding: 6px; text-align: center; font-style: italic; }

/* Filter */
.row.hidden { display: none !important; }

/* Footer */
footer {
  margin-top: 32px;
  padding-top: 16px;
  border-top: 1px solid #30363d;
  color: #7d8590;
  font-size: 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.mono { color: #e6edf3; }
.footer-detail summary { cursor: pointer; color: #79c0ff; }
.footer-detail ul { margin: 6px 0; padding-left: 18px; font-size: 11px; }
"""


_JS = """
(function () {
  var input = document.getElementById('filter');
  if (!input) return;
  input.addEventListener('input', function () {
    var q = input.value.trim().toLowerCase();
    var rows = document.querySelectorAll('[data-search]');
    rows.forEach(function (row) {
      if (!q || row.getAttribute('data-search').indexOf(q) !== -1) {
        row.classList.remove('hidden');
      } else {
        row.classList.add('hidden');
      }
    });
  });
})();
"""


# ---- public API ----------------------------------------------------------


def render(scan: Dict[str, Any]) -> str:
    """Render a scan output dict to a self-contained HTML string."""
    body = "".join([
        _render_header(scan),
        _render_search(),
        _render_workflow(scan),
        _render_idor(scan),
        _render_exploit_view(scan),
        _render_priority(scan),
        _render_paths(scan),
        _render_discoveries(scan),
        _render_findings(scan),
        _render_footer(scan),
    ])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>GhostMap Report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
{body}
</main>
<script>{_JS}</script>
</body>
</html>
"""
