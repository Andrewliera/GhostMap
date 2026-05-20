"""Bug bounty workflow and report generation helpers for GhostMap.

This module intentionally stays conservative: it turns GhostMap scan output
into triage and report drafts, but it does not claim a vulnerability is
confirmed unless the scan data contains confirmed behavior signals.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse


Scan = Dict[str, Any]
WorkflowItem = Dict[str, Any]


def load_scan(path: str) -> Scan:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_text(path: str, content: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def build_workflow(scan: Scan, max_items: int = 12) -> Dict[str, Any]:
    """Build a bug bounty triage board from a GhostMap scan report."""
    items: List[WorkflowItem] = []
    seen_targets = set()

    for row in scan.get("exploit_view") or []:
        target = row.get("target") or row.get("url") or ""
        if not target:
            continue
        normalized = _norm_url(target)
        seen_targets.add(normalized)
        items.append(_item_from_exploit(row, len(items) + 1))

    auto_by_url = {
        _norm_url(t.get("url")): t
        for t in scan.get("idor_auto_tests") or []
        if t.get("url")
    }

    for cand in scan.get("idor_results") or []:
        target = cand.get("url") or ""
        if not target:
            continue
        normalized = _norm_url(target)
        if normalized in seen_targets:
            continue
        seen_targets.add(normalized)
        items.append(_item_from_idor(cand, auto_by_url.get(normalized), len(items) + 1))

    for ep in scan.get("prioritized_endpoints") or []:
        target = ep.get("url") or ""
        if not target:
            continue
        normalized = _norm_url(target)
        if normalized in seen_targets:
            continue
        # Priority endpoints are useful, but lower confidence than Exploit View.
        if ep.get("score", 0) < 8:
            continue
        seen_targets.add(normalized)
        items.append(_item_from_endpoint(ep, len(items) + 1))
        if len(items) >= max_items:
            break

    items = sorted(items, key=_sort_key, reverse=True)[:max_items]
    for idx, item in enumerate(items, start=1):
        item["id"] = f"GM-{idx:03d}"

    _apply_verification_state(items, scan.get("verification") or {})

    scope = scan.get("scope") or {}
    risk = scan.get("risk_summary") or {}
    pages = scan.get("pages") or []

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "program": scope.get("program") or "permissive",
        "platform": scope.get("platform") or "",
        "target": pages[0].get("url") if pages else "",
        "risk_summary": risk,
        "items": items,
        "next_actions": _next_actions(items),
    }


def render_workflow_markdown(scan: Scan) -> str:
    workflow = build_workflow(scan)
    risk = workflow.get("risk_summary") or {}
    lines: List[str] = []

    lines.append("# GhostMap Bug Bounty Workflow")
    lines.append("")
    lines.append(f"Generated: {workflow.get('generated_at')}")
    lines.append(f"Target: {_md(workflow.get('target') or 'unknown')}")
    lines.append(f"Program: {_md(workflow.get('program') or 'unknown')}")
    if workflow.get("platform"):
        lines.append(f"Platform: {_md(workflow.get('platform'))}")
    lines.append(
        "Risk: "
        f"{_md(risk.get('grade', 'INFO'))} "
        f"(score={_md(risk.get('score', 0))}, "
        f"findings={_md(risk.get('finding_count', 0))})"
    )
    lines.append("")

    lines.append("## Triage Board")
    lines.append("")
    lines.append("| ID | Severity | Status | Confidence | Target |")
    lines.append("|---|---:|---|---|---|")
    for item in workflow["items"]:
        lines.append(
            "| "
            f"{_md(item['id'])} | "
            f"{_md(item.get('severity', 'INFO'))} | "
            f"{_md(item.get('status', 'triage'))} | "
            f"{_md(item.get('confidence', 'LOW'))} | "
            f"{_md(item.get('target', ''))} |"
        )
    if not workflow["items"]:
        lines.append("| — | INFO | no_actionable_items | — | No actionable workflow items were generated. |")
    lines.append("")

    lines.append("## Next Actions")
    lines.append("")
    for action in workflow["next_actions"]:
        lines.append(f"- [ ] {_md(action)}")
    lines.append("")

    for item in workflow["items"]:
        lines.extend(_render_item_markdown(item))

    return "\n".join(lines).rstrip() + "\n"


def render_bounty_report_markdown(scan: Scan, finding: str = "1") -> str:
    workflow = build_workflow(scan)
    item = resolve_workflow_item(workflow, finding)
    if not item:
        raise ValueError(f"No workflow item found for finding {finding!r}")

    title = _title_for_item(item)
    target = item.get("target") or ""
    method = item.get("method") or "GET"
    risk = scan.get("risk_summary") or {}
    scope = scan.get("scope") or {}

    lines: List[str] = []
    lines.append(f"# {title}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(
        "GhostMap identified a security-relevant candidate that needs manual verification. "
        "This draft is intentionally conservative and should only be submitted after the "
        "observed behavior is reproduced in scope without accessing another user's private data."
    )
    lines.append("")
    lines.append("## Target")
    lines.append("")
    lines.append(f"- Program: {_md(scope.get('program') or 'unknown')}")
    if scope.get("platform"):
        lines.append(f"- Platform: {_md(scope.get('platform'))}")
    lines.append(f"- Endpoint: `{_code(target)}`")
    if item.get("entry"):
        lines.append(f"- Entry point: `{_code(item.get('entry'))}`")
    lines.append(f"- Method observed: `{_code(method)}`")
    lines.append(f"- GhostMap workflow ID: `{_code(item.get('id'))}`")
    lines.append("")

    lines.append("## Current Status")
    lines.append("")
    lines.append(f"- Severity candidate: {_md(item.get('severity', 'INFO'))}")
    lines.append(f"- Confidence: {_md(item.get('confidence', 'LOW'))}")
    lines.append(f"- Reportability: {_md(item.get('reportability', item.get('status', 'triage_candidate')))}")
    lines.append(f"- Verification status: {_md(item.get('verification_status', 'candidate'))}")
    if item.get("verification_notes"):
        lines.append(f"- Verification notes: {_md(len(item.get('verification_notes') or []))}")
    if item.get("verification_evidence"):
        lines.append(f"- Verification evidence items: {_md(len(item.get('verification_evidence') or []))}")
    lines.append(f"- Overall scan grade: {_md(risk.get('grade', 'INFO'))} / score {_md(risk.get('score', 0))}")
    lines.append("")

    lines.append("## Evidence Observed by GhostMap")
    lines.append("")
    for evidence in item.get("evidence") or ["No concrete evidence attached; use this as a triage lead only."]:
        lines.append(f"- {_md(evidence)}")
    lines.append("")

    if item.get("evidence_bundles"):
        lines.append("## Attached Sanitized Evidence")
        lines.append("")
        for bundle in item.get("evidence_bundles") or []:
            lines.append(f"### {_md(bundle.get('id'))}: {_md(bundle.get('label'))}")
            if bundle.get("note"):
                lines.append(f"- Note: {_md(bundle.get('note'))}")
            for kind in ("request", "response"):
                part = bundle.get(kind)
                if not part:
                    continue
                lines.append(f"- {kind.title()} source: `{_code(part.get('path'))}`")
                lines.append(f"- {kind.title()} SHA-256: `{_code(part.get('sha256'))}`")
                if part.get("truncated"):
                    lines.append(f"- {kind.title()} preview truncated to {_md(part.get('max_chars'))} chars")
            lines.append("")
        lines.append("")

    lines.append("## Why This May Matter")
    lines.append("")
    for reason in item.get("reasons") or ["Endpoint appears security-relevant and should be manually reviewed."]:
        lines.append(f"- {_md(reason)}")
    lines.append("")

    lines.append("## Safe Verification Steps")
    lines.append("")
    for step in _verification_steps(item):
        lines.append(f"{step}")
    lines.append("")

    lines.append("## Observed Behavior")
    lines.append("")
    lines.append("Replace this section with the exact manually reproduced behavior, including HTTP status, response length, and relevant non-sensitive response fields.")
    lines.append("")

    lines.append("## Expected Behavior")
    lines.append("")
    lines.append("The application should enforce authorization and should not expose object-specific or account-specific data to unauthorized users or unrelated accounts.")
    lines.append("")

    lines.append("## Impact")
    lines.append("")
    lines.append("Impact is not confirmed yet. If manual verification proves unauthorized access or excessive data exposure, describe the minimum concrete data exposed and why it matters. Do not include private user data in the report.")
    lines.append("")

    lines.append("## Submission Decision")
    lines.append("")
    if item.get("verification_status") == "confirmed":
        lines.append("GhostMap verification tracking marks this item as confirmed. Review the notes/evidence and submit only if the proof is minimal, sanitized, and in scope.")
        lines.append("")
    elif item.get("verification_status") == "not_reportable":
        lines.append("GhostMap verification tracking marks this item as not reportable. Do not submit unless new evidence changes the status.")
        lines.append("")
    lines.append("- [ ] Confirm target is in scope")
    lines.append("- [ ] Confirm testing type is allowed by the program")
    lines.append("- [ ] Reproduce with minimal requests")
    lines.append("- [ ] Avoid accessing another user's private data")
    lines.append("- [ ] Attach sanitized request/response evidence")
    lines.append("- [ ] Only submit if there is demonstrable security impact")
    lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def resolve_workflow_item(workflow: Dict[str, Any], finding: str) -> Optional[WorkflowItem]:
    items = workflow.get("items") or []
    if not items:
        return None

    needle = str(finding).strip()
    if needle.isdigit():
        idx = int(needle) - 1
        if 0 <= idx < len(items):
            return items[idx]

    needle_upper = needle.upper()
    for item in items:
        if str(item.get("id", "")).upper() == needle_upper:
            return item
    return None


def _apply_verification_state(items: List[WorkflowItem], verification: Dict[str, Any]) -> None:
    """Overlay human verification state onto regenerated workflow items."""
    for item in items:
        item_id = item.get("id")
        entry = verification.get(item_id, {}) if item_id else {}
        item["verification_status"] = entry.get("status", "candidate")
        item["verification_updated_at"] = entry.get("updated_at", "")
        item["verification_notes"] = entry.get("notes", [])
        item["verification_evidence"] = entry.get("evidence", [])
        item["evidence_bundles"] = entry.get("evidence_bundles", [])

        # Verification status should influence the triage board without hiding
        # the original workflow status.
        if entry.get("status") == "confirmed":
            item["status"] = "confirmed_manual_verification"
            item["reportability"] = "confirmed_ready_for_sanitized_report_draft"
            item["confidence"] = "HIGH"
        elif entry.get("status") == "not_reportable":
            item["status"] = "not_reportable"
            item["reportability"] = "not_reportable"
        elif entry.get("status") == "reported":
            item["status"] = "reported"
            item["reportability"] = "submitted_to_program"
        elif entry.get("status") == "paid":
            item["status"] = "paid"
            item["reportability"] = "paid_or_rewarded"


def _item_from_exploit(row: Dict[str, Any], idx: int) -> WorkflowItem:
    status = _status_from_reportability(row.get("reportability"))
    return {
        "id": f"GM-{idx:03d}",
        "source": "exploit_view",
        "title": _title_from_url(row.get("target")),
        "severity": row.get("severity") or "INFO",
        "score": row.get("score", 0),
        "confidence": row.get("confidence") or "LOW",
        "status": status,
        "reportability": row.get("reportability") or status,
        "entry": row.get("entry") or "",
        "method": row.get("method") or "GET",
        "target": row.get("target") or "",
        "reasons": row.get("reasons") or [],
        "evidence": row.get("evidence") or [],
        "recommended_tests": _default_tests(row.get("target"), row.get("method")),
    }


def _item_from_idor(cand: Dict[str, Any], auto: Optional[Dict[str, Any]], idx: int) -> WorkflowItem:
    evidence = list(cand.get("evidence") or [])
    reasons = ["Identifier-like value observed in endpoint or request"]
    status = "needs_manual_validation"
    confidence = cand.get("confidence") or "LOW"

    if auto:
        if auto.get("skipped"):
            evidence.append(f"IDOR auto-test skipped: {auto.get('reason')}")
            status = "needs_allowed_testing"
        else:
            verdict = auto.get("verdict") or {}
            if verdict.get("verdict"):
                evidence.append(f"IDOR auto-test verdict: {verdict.get('verdict')} ({verdict.get('confidence')})")
                evidence.append(verdict.get("reason"))
            if verdict.get("verdict") in {"possible_idor_behavior", "possible_unvalidated_identifier"}:
                status = "confirmed_behavior_needs_manual_validation"
                confidence = verdict.get("confidence") or confidence

    return {
        "id": f"GM-{idx:03d}",
        "source": "idor_candidate",
        "title": _title_from_url(cand.get("url")),
        "severity": cand.get("severity") or "LOW",
        "score": 8,
        "confidence": confidence,
        "status": status,
        "reportability": status,
        "entry": "",
        "method": _method_from_request(cand.get("request")),
        "target": cand.get("url") or "",
        "reasons": reasons,
        "evidence": [e for e in evidence if e],
        "recommended_tests": cand.get("recommended_tests") or _default_tests(cand.get("url"), None),
    }


def _item_from_endpoint(ep: Dict[str, Any], idx: int) -> WorkflowItem:
    status = "needs_manual_triage"
    if ep.get("status") in [401, 403]:
        status = "needs_authenticated_testing"
    return {
        "id": f"GM-{idx:03d}",
        "source": "priority_endpoint",
        "title": _title_from_url(ep.get("url")),
        "severity": "MEDIUM" if ep.get("score", 0) >= 10 else "LOW",
        "score": ep.get("score", 0),
        "confidence": "LOW",
        "status": status,
        "reportability": "triage_candidate_not_reportable_yet",
        "entry": "",
        "method": _method_from_request(ep.get("request")),
        "target": ep.get("url") or "",
        "reasons": ep.get("reasons") or [],
        "evidence": _endpoint_evidence(ep),
        "recommended_tests": _default_tests(ep.get("url"), _method_from_request(ep.get("request"))),
    }


def _endpoint_evidence(ep: Dict[str, Any]) -> List[str]:
    evidence = []
    if ep.get("status"):
        evidence.append(f"Observed HTTP {ep.get('status')} response")
    if ep.get("classification"):
        evidence.append(f"Classified as {ep.get('classification')}")
    if ep.get("params"):
        interesting = [p for p in ep.get("params") or [] if p.get("kind") != "generic"]
        for p in interesting[:3]:
            evidence.append(f"Parameter {p.get('name')} detected ({p.get('kind')})")
    return evidence


def _render_item_markdown(item: WorkflowItem) -> List[str]:
    lines: List[str] = []
    lines.append(f"## {item.get('id')} — {_md(item.get('title') or item.get('target'))}")
    lines.append("")
    lines.append(f"- Source: {_md(item.get('source'))}")
    lines.append(f"- Severity: {_md(item.get('severity'))}")
    lines.append(f"- Score: {_md(item.get('score'))}")
    lines.append(f"- Confidence: {_md(item.get('confidence'))}")
    lines.append(f"- Status: {_md(item.get('status'))}")
    lines.append(f"- Verification Status: {_md(item.get('verification_status', 'candidate'))}")
    lines.append(f"- Target: `{_code(item.get('target'))}`")
    if item.get("entry"):
        lines.append(f"- Entry: `{_code(item.get('entry'))}`")
    lines.append(f"- Method: `{_code(item.get('method') or 'GET')}`")
    lines.append("")

    if item.get("evidence"):
        lines.append("### Evidence")
        for ev in item["evidence"]:
            lines.append(f"- {_md(ev)}")
        lines.append("")

    if item.get("reasons"):
        lines.append("### Reasons")
        for reason in item["reasons"]:
            lines.append(f"- {_md(reason)}")
        lines.append("")

    if item.get("evidence_bundles"):
        lines.append("### Attached Evidence Bundles")
        for bundle in item.get("evidence_bundles") or []:
            parts = []
            if bundle.get("request"):
                parts.append("request")
            if bundle.get("response"):
                parts.append("response")
            lines.append(
                f"- {_md(bundle.get('id'))}: {_md(bundle.get('label'))} "
                f"({_md(', '.join(parts) or 'note')})"
            )
        lines.append("")

    lines.append("### Verification Checklist")
    for test in item.get("recommended_tests") or _default_tests(item.get("target"), item.get("method")):
        lines.append(f"- [ ] {_md(test)}")
    lines.append("")
    return lines


def _verification_steps(item: WorkflowItem) -> List[str]:
    target = _code(item.get("target") or "")
    method = _code(item.get("method") or "GET")
    steps = [
        f"1. Confirm the endpoint is in scope: `{target}`.",
        f"2. Reproduce the observed request using method `{method}` with only your own authorized account/session if authentication is required.",
        "3. Capture the baseline response status, response length, and non-sensitive field names.",
        "4. Compare unauthenticated, authenticated, and invalid-identifier behavior where the program permits it.",
        "5. If testing object identifiers, use only objects you own or objects explicitly authorized by the program.",
        "6. Stop if the response indicates access to another user's private data; preserve minimal sanitized evidence only.",
    ]
    return steps


def _default_tests(target: Optional[str], method: Optional[str]) -> List[str]:
    target = target or "the endpoint"
    checks = [
        "Confirm the target is in scope and the test type is allowed.",
        "Compare unauthenticated versus authenticated response behavior.",
        "Review response fields for excessive data exposure without storing private data.",
    ]
    lower = target.lower()
    if "{uuid}" in lower or "{id}" in lower or re.search(r"/\d{3,}(?:/|$)", lower):
        checks.append("Mutate the identifier with an invalid value and verify the server rejects it.")
        checks.append("If permitted, compare with another object ID that belongs to your own account.")
    if (method or "").upper() not in {"GET", ""}:
        checks.append("Replay the original method/body exactly before attempting any identifier mutation.")
    return checks


def _next_actions(items: Iterable[WorkflowItem]) -> List[str]:
    items = list(items)
    if not items:
        return [
            "No immediate bounty candidates. Re-run with a larger crawl limit or authenticated scope if allowed.",
            "Review HTML report for hidden routes and low-risk workflow clues.",
        ]

    actions = []
    top = items[0]
    actions.append(f"Manually verify {top.get('id')} first: {top.get('target')}")
    if any(i.get("status") == "needs_authenticated_testing" for i in items):
        actions.append("Run authenticated replay only on programs where authenticated scanning is explicitly permitted.")
    if any("idor" in i.get("source", "") for i in items):
        actions.append("For IDOR candidates, test only owned/authorized object identifiers and document invalid-ID rejection behavior.")
    actions.append("Generate a draft report only after manual verification shows concrete security impact.")
    return actions


def _status_from_reportability(value: Optional[str]) -> str:
    value = value or ""
    if "confirmed" in value:
        return "confirmed_behavior_needs_manual_validation"
    if "authenticated" in value:
        return "needs_authenticated_testing"
    if "auth_replay" in value or "manual_validation" in value:
        return "needs_manual_validation"
    return "triage_candidate_not_reportable_yet"


def _sort_key(item: WorkflowItem) -> tuple:
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    status_rank = {
        "confirmed_behavior_needs_manual_validation": 4,
        "needs_manual_validation": 3,
        "needs_authenticated_testing": 2,
        "needs_manual_triage": 1,
        "triage_candidate_not_reportable_yet": 0,
    }
    return (
        status_rank.get(item.get("status") or "", 0),
        severity_rank.get((item.get("severity") or "INFO").upper(), 0),
        int(item.get("score") or 0),
    )


def _title_for_item(item: WorkflowItem) -> str:
    status = item.get("status") or "candidate"
    target = item.get("target") or "endpoint"
    if "idor" in item.get("source", "") or "{id}" in target or "{uuid}" in target:
        return "Potential broken object-level authorization candidate"
    if status == "needs_authenticated_testing":
        return "Auth-protected endpoint requires access-control verification"
    if "/api/" in target:
        return "API endpoint requires excessive data exposure review"
    return "GhostMap triage candidate"


def _title_from_url(url: Optional[str]) -> str:
    if not url:
        return "Triage candidate"
    parsed = urlparse(url)
    path = parsed.path.strip("/") or parsed.netloc or url
    path = re.sub(r"[{}]", "", path)
    path = path.replace("/", " → ")
    return path[:120]


def _method_from_request(request: Optional[Dict[str, Any]]) -> str:
    if not request:
        return "GET"
    return (request.get("method") or "GET").upper()


def _norm_url(url: Optional[str]) -> str:
    url = (url or "").split("#", 1)[0].rstrip("/")
    url = re.sub(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "{uuid}",
        url,
        flags=re.IGNORECASE,
    )
    url = re.sub(r"/\d{3,}(?=/|$)", "/{id}", url)
    return url


def _md(value: Any) -> str:
    text = str(value or "")
    return text.replace("|", "\\|").replace("\n", " ")


def _code(value: Any) -> str:
    return str(value or "").replace("`", "'")
