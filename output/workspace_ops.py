"""
Workspace-aware workflow/report/verify/evidence operations.

The existing bounty_report, verification, and evidence modules operate on a
single scan JSON. This module bridges those operations to a workspace's
findings.json registry so the same renderers can be used end-to-end across
all scans of a program with stable F-XXXXXX IDs.

Public API:
  build_workspace_workflow(workspace) -> Dict
      Build a workflow-shape dict from the registry. Drop-in compatible
      with render_workflow_markdown / render_bounty_report_markdown.

  resolve_workspace_finding(workspace, finding) -> Dict | None
      Look up a finding by F-### ID or by 1-based index in severity order.

  update_workspace_verification(...)
      Thin wrapper for Workspace.update_verification that also adds notes.

  attach_workspace_evidence(...)
      Attach evidence to a registry entry, copy raw files into
      workspaces/<program>/evidence/F-###/.

  render_workspace_report(workspace, finding) -> str
      Render a single-finding bounty report from the registry.

  import_scan_into_workspace(workspace, scan_json_path) -> Dict
      Migration: take a legacy per-scan JSON with GM-### IDs and register
      its findings in the workspace. Transcribes any per-scan verification
      state onto the matched registry entries.

This module does NOT duplicate renderers. It builds workflow-shape dicts
that the existing renderers consume.
"""

from __future__ import annotations

import json
import os
import shutil
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.workspace import Workspace
from output.bounty_report import (
    render_workflow_markdown,
    render_bounty_report_markdown,
)
from output.evidence import sanitize_evidence_text


_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def build_workspace_workflow(workspace: Workspace) -> Dict[str, Any]:
    """
    Read the workspace registry and produce a workflow-shape dict that
    render_workflow_markdown can consume directly. Stable F-### IDs are
    preserved on each item.
    """
    doc = workspace.load_findings()
    findings_map = doc.get("findings") or {}
    scans_log = doc.get("scans_log") or []
    latest_scan = scans_log[-1] if scans_log else {}

    items: List[Dict[str, Any]] = []
    for fid, entry in findings_map.items():
        v = entry.get("verification") or {}
        items.append({
            "id": fid,  # already F-XXXXXX, do not renumber
            "target": entry.get("target") or "",
            "source": entry.get("source") or "",
            "severity": entry.get("severity") or "INFO",
            "type": entry.get("type") or "",
            "status": _status_from_verification(v),
            "confidence": _confidence_from_verification(v, entry),
            "reportability": _reportability_from_verification(v),
            "evidence": _format_evidence_summary(v),
            "reasons": [
                f"first seen in scan {entry.get('first_seen_scan') or 'unknown'}",
                f"last seen in scan {entry.get('last_seen_scan') or 'unknown'}",
            ],
            "verification_status": v.get("status", "candidate"),
            "verification_updated_at": v.get("updated_at", ""),
            "verification_notes": v.get("notes") or [],
            "verification_evidence": v.get("evidence") or [],
            "evidence_bundles": v.get("evidence_bundles") or [],
        })

    # Sort by severity desc, then by verification status priority desc
    items.sort(key=_item_sort_key, reverse=True)

    return {
        "generated_at": _now(),
        "program": doc.get("program") or workspace.program,
        "platform": doc.get("platform") or "",
        "target": latest_scan.get("target_url") or "",
        "risk_summary": {
            "grade": latest_scan.get("risk_grade") or "INFO",
            "score": latest_scan.get("risk_score") or 0,
            "finding_count": latest_scan.get(
                "risk_finding_count",
                latest_scan.get("total_findings_in_scan", len(items)),
            ),
            "registered_finding_count": len(items),
        },
        "items": items,
        "next_actions": _next_actions_for_workspace(items, latest_scan),
    }


def resolve_workspace_finding(
    workspace: Workspace, finding: str
) -> Optional[Dict[str, Any]]:
    """
    Look up a finding in a workspace by either:
      - F-XXXXXX stable ID (preferred), or
      - 1-based index into the sorted workflow (for parity with old CLI).
    """
    workflow = build_workspace_workflow(workspace)
    items = workflow.get("items") or []

    if not finding:
        return items[0] if items else None

    if finding.startswith("F-"):
        for item in items:
            if item.get("id") == finding:
                return item
        return None

    # 1-based numeric index
    try:
        idx = int(finding)
    except ValueError:
        return None
    if 1 <= idx <= len(items):
        return items[idx - 1]
    return None


def render_workspace_workflow_markdown(workspace: Workspace) -> str:
    """Render the registry as a markdown triage board."""
    workflow = build_workspace_workflow(workspace)
    md = render_workflow_markdown(_synthesize_scan_for_renderer(workflow))
    # Legacy renderer assigns GM-### sequentially. Replace each GM-###
    # with the matching F-### in our workspace items so the output uses
    # the stable workspace IDs throughout.
    items = workflow.get("items") or []
    for i, item in enumerate(items, start=1):
        gm_id = f"GM-{i:03d}"
        md = md.replace(gm_id, item["id"])
    # The legacy renderer also writes its own "Next Actions" block based
    # on items only. Replace it with our workspace-aware version that
    # also considers scan history for the empty-registry case.
    md = _override_next_actions_block(md, workflow.get("next_actions") or [])
    return md


def _override_next_actions_block(md: str, actions: List[str]) -> str:
    """Replace the Next Actions section in rendered workflow markdown."""
    lines = md.split("\n")
    try:
        start = next(
            i for i, line in enumerate(lines)
            if line.strip() == "## Next Actions"
        )
    except StopIteration:
        return md
    # Find the next "## " heading after start; replace lines [start+1, end)
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("## ") or lines[j].startswith("# "):
            end = j
            break
    new_block = [""] + [f"- [ ] {a}" for a in actions] + [""]
    return "\n".join(lines[:start + 1] + new_block + lines[end:])


def render_workspace_report(workspace: Workspace, finding: str) -> str:
    """Render a single-finding bounty report from the registry."""
    item = resolve_workspace_finding(workspace, finding)
    if not item:
        raise ValueError(f"finding not in workspace: {finding!r}")
    workflow = build_workspace_workflow(workspace)
    # The legacy renderer reassigns GM-### IDs to its items. Find the
    # 1-based index of our finding so the renderer locates the same row.
    items = workflow.get("items") or []
    target_id = item["id"]
    index = next(
        (i + 1 for i, it in enumerate(items) if it.get("id") == target_id),
        None,
    )
    if index is None:
        raise ValueError(f"finding not in synthesized workflow: {target_id!r}")
    md = render_bounty_report_markdown(
        _synthesize_scan_for_renderer(workflow), finding=str(index)
    )
    # Patch the GM-### back to F-### in the rendered markdown so the
    # user sees the stable ID everywhere.
    gm_id = f"GM-{index:03d}"
    return md.replace(gm_id, target_id)


def update_workspace_verification(
    workspace: Workspace,
    finding: str,
    status: Optional[str] = None,
    note: Optional[str] = None,
    evidence: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Update verification state in the workspace registry.
    Accepts either F-### or a 1-based index for the finding selector.
    """
    item = resolve_workspace_finding(workspace, finding)
    if not item:
        raise ValueError(f"finding not in workspace: {finding!r}")
    return workspace.update_verification(
        item["id"], status=status, note=note, evidence=evidence
    )


def attach_workspace_evidence(
    workspace: Workspace,
    finding: str,
    request_path: Optional[str] = None,
    response_path: Optional[str] = None,
    label: Optional[str] = None,
    note: Optional[str] = None,
    max_chars: int = 6000,
) -> Dict[str, Any]:
    """
    Attach a sanitized evidence bundle to a workspace finding, copy the
    raw originals into workspaces/<program>/evidence/F-###/ so the user
    has them for their own reference. The registry stores only the
    sanitized preview, not the raw text.
    """
    item = resolve_workspace_finding(workspace, finding)
    if not item:
        raise ValueError(f"finding not in workspace: {finding!r}")
    finding_id = item["id"]

    if not (request_path or response_path or note):
        raise ValueError(
            "provide --request, --response, or --note to attach evidence"
        )

    evidence_dir = workspace.evidence_dir_for(finding_id)
    bundle: Dict[str, Any] = {
        "id": _next_bundle_id(workspace, finding_id),
        "at": _now(),
        "label": label or "sanitized request/response evidence",
        "note": note or "",
        "request": None,
        "response": None,
    }

    if request_path:
        bundle["request"] = _ingest_evidence_file(
            request_path, evidence_dir, kind="request", max_chars=max_chars
        )
    if response_path:
        bundle["response"] = _ingest_evidence_file(
            response_path, evidence_dir, kind="response", max_chars=max_chars
        )

    # Persist the bundle in the registry entry
    doc = workspace.load_findings()
    entry = (doc.get("findings") or {}).get(finding_id)
    if not entry:
        raise ValueError(f"finding registry missing: {finding_id!r}")
    v = entry.setdefault("verification", {
        "status": "candidate", "notes": [], "evidence": [],
        "evidence_bundles": [], "history": [],
    })
    v.setdefault("evidence_bundles", []).append(bundle)
    if note:
        v.setdefault("notes", []).append({"at": _now(), "text": note})
    v.setdefault("history", []).append({
        "at": _now(),
        "evidence_bundle": bundle["id"],
        "label": bundle["label"],
    })
    v["updated_at"] = _now()
    workspace._save_findings(doc)
    return bundle


def import_scan_into_workspace(
    workspace: Workspace, scan_json_path: str
) -> Dict[str, Any]:
    """
    Migrate a legacy per-scan JSON into the workspace registry.

    Reads the scan, registers its findings (assigning stable F-### IDs),
    and transcribes any pre-existing per-scan `verification` state onto
    the matching registry entries by GM-### → F-### mapping.

    Returns a summary dict: {scan_id, registered_count, migrated_verification_count}.
    """
    with open(scan_json_path, "r", encoding="utf-8") as f:
        scan = json.load(f)

    scan_id = os.path.splitext(os.path.basename(scan_json_path))[0]
    # Register all findings into the workspace
    doc_before = deepcopy(workspace.load_findings())
    workspace.register_scan(scan, scan_id)
    doc_after = workspace.load_findings()

    registered = (
        set(doc_after.get("findings", {}).keys())
        - set(doc_before.get("findings", {}).keys())
    )

    # Transcribe legacy GM-### verification onto matched F-### entries
    migrated = 0
    legacy_verification = scan.get("verification") or {}
    if legacy_verification:
        # The legacy build_workflow used GM-### sorted by severity. We re-run
        # the same sort here to map GM-### → fingerprint → F-###.
        from output.bounty_report import build_workflow
        legacy_workflow = build_workflow(scan)
        for legacy_item in legacy_workflow.get("items") or []:
            gm_id = legacy_item.get("id")
            legacy_entry = legacy_verification.get(gm_id)
            if not gm_id or not legacy_entry:
                continue
            # Find the matching F- entry by fingerprint
            target = legacy_item.get("target") or ""
            fid = _find_fid_by_target(doc_after, target)
            if not fid:
                continue
            entry = doc_after["findings"][fid]
            v = entry.setdefault("verification", {})
            v["status"] = legacy_entry.get("status") or v.get("status") or "candidate"
            v["notes"] = (v.get("notes") or []) + (legacy_entry.get("notes") or [])
            v["evidence"] = (v.get("evidence") or []) + (legacy_entry.get("evidence") or [])
            v["history"] = (v.get("history") or []) + (legacy_entry.get("history") or [])
            v["updated_at"] = _now()
            v.setdefault("history", []).append({
                "at": _now(),
                "note": f"imported from {scan_id} (was {gm_id})",
            })
            migrated += 1
        workspace._save_findings(doc_after)

    return {
        "scan_id": scan_id,
        "registered_count": len(registered),
        "migrated_verification_count": migrated,
    }


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _synthesize_scan_for_renderer(workflow: Dict[str, Any]) -> Dict[str, Any]:
    """
    The existing renderers call build_workflow(scan) internally and read
    scan.scope/risk_summary/pages. Wrap the workspace workflow in a thin
    scan-shape so the renderer can consume it without modification.

    We populate idor_results/exploit_view/prioritized_endpoints from the
    workflow items so build_workflow re-derives the same items but keeps
    our stable F-### IDs (it would re-assign GM-###; we override that
    after the fact below in _render via post-processing the items list).
    """
    items = workflow.get("items") or []
    # Embed the workflow under a synthetic key the renderer doesn't read,
    # and pre-populate idor_results so build_workflow finds the same
    # targets. We use a custom marker so build_workflow's deduplication
    # picks them up cleanly.
    synthetic_idor = []
    synthetic_exploit = []
    synthetic_priority = []
    for item in items:
        target = item.get("target") or ""
        if not target:
            continue
        source = item.get("source") or ""
        if "exploit" in source:
            synthetic_exploit.append({
                "target": target,
                "method": "GET",
                "severity": item.get("severity"),
                "reasons": item.get("reasons") or [],
                "confidence": item.get("confidence"),
                "evidence": item.get("evidence") or [],
                "reportability": item.get("reportability"),
            })
        elif source == "prioritized_endpoints":
            synthetic_priority.append({
                "url": target,
                "score": 10,
                "classification": item.get("type") or "",
                "reasons": item.get("reasons") or [],
            })
        else:  # default to IDOR
            synthetic_idor.append({
                "url": target,
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "type": item.get("type") or "idor_candidate",
                "params": [],
                "evidence": item.get("evidence") or [],
            })

    return {
        "scope": {
            "program": workflow.get("program"),
            "platform": workflow.get("platform"),
        },
        "pages": [{"url": workflow.get("target")}],
        "risk_summary": workflow.get("risk_summary") or {},
        "exploit_view": synthetic_exploit,
        "idor_results": synthetic_idor,
        "idor_auto_tests": [],
        "prioritized_endpoints": synthetic_priority,
        # Verification keyed by F-### so build_workflow's overlay applies.
        "verification": {
            item["id"]: {
                "status": item.get("verification_status"),
                "updated_at": item.get("verification_updated_at"),
                "notes": item.get("verification_notes") or [],
                "evidence": item.get("verification_evidence") or [],
                "evidence_bundles": item.get("evidence_bundles") or [],
            }
            for item in items
        },
    }


def _status_from_verification(v: Dict[str, Any]) -> str:
    status = (v or {}).get("status") or "candidate"
    mapping = {
        "candidate": "triage_candidate_not_reportable_yet",
        "needs_auth": "needs_authenticated_testing",
        "testing": "needs_manual_validation",
        "confirmed": "confirmed_manual_verification",
        "not_reportable": "not_reportable",
        "reported": "reported",
        "paid": "paid",
    }
    return mapping.get(status, status)


def _confidence_from_verification(
    v: Dict[str, Any], entry: Dict[str, Any]
) -> str:
    status = (v or {}).get("status") or "candidate"
    if status in ("confirmed", "reported", "paid"):
        return "HIGH"
    if status == "testing":
        return "MEDIUM"
    return "LOW"


def _reportability_from_verification(v: Dict[str, Any]) -> str:
    status = (v or {}).get("status") or "candidate"
    return {
        "candidate": "not_reportable_yet",
        "needs_auth": "blocked_by_authenticated_testing",
        "testing": "manual_verification_in_progress",
        "confirmed": "confirmed_ready_for_sanitized_report_draft",
        "not_reportable": "not_reportable",
        "reported": "submitted_to_program",
        "paid": "paid_or_rewarded",
    }.get(status, "not_reportable_yet")


def _format_evidence_summary(v: Dict[str, Any]) -> List[str]:
    out = []
    for ev in (v or {}).get("evidence") or []:
        out.append(str(ev.get("value", "")))
    for b in (v or {}).get("evidence_bundles") or []:
        out.append(f"{b.get('id')}: {b.get('label')}")
    return out


def _item_sort_key(item: Dict[str, Any]) -> tuple:
    status_rank = {
        "confirmed_manual_verification": 4,
        "needs_manual_validation": 3,
        "needs_authenticated_testing": 2,
        "triage_candidate_not_reportable_yet": 1,
    }
    return (
        status_rank.get(item.get("status") or "", 0),
        _SEV_RANK.get((item.get("severity") or "INFO").upper(), 0),
    )


def _next_actions_for_workspace(
    items: List[Dict[str, Any]],
    latest_scan: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """High-signal next actions for the engagement based on registry state."""
    confirmed = [i for i in items if i.get("verification_status") == "confirmed"]
    testing = [i for i in items if i.get("verification_status") == "testing"]
    needs_auth = [
        i for i in items if i.get("verification_status") == "needs_auth"
    ]
    candidates = [
        i for i in items
        if i.get("verification_status") in (None, "candidate")
    ]
    actions: List[str] = []
    if confirmed:
        actions.append(
            f"Draft and submit reports for {len(confirmed)} confirmed finding(s) "
            f"(use: ghostmap report -w <program> --finding <F-id>)"
        )
    if testing:
        actions.append(
            f"Continue manual verification of {len(testing)} in-progress finding(s)"
        )
    if needs_auth:
        actions.append(
            f"Capture authenticated session for {len(needs_auth)} "
            f"auth-required finding(s) (use: --cookie / --auth-header)"
        )
    if candidates:
        actions.append(
            f"Triage {len(candidates)} new candidate(s); "
            f"mark as testing/needs_auth/not_reportable"
        )
    if not actions:
        # Scan ran but no findings qualified for the registry. This is
        # common on static or simple sites — be honest about why and
        # what to try next.
        if latest_scan:
            total = latest_scan.get("total_findings_in_scan", 0)
            grade = latest_scan.get("risk_grade", "INFO")
            if total == 0:
                actions.append(
                    "Last scan found nothing actionable. Try a deeper crawl "
                    "with --limit 50 or a different entry point (e.g. /api, "
                    "an authenticated section)."
                )
            else:
                actions.append(
                    f"Last scan surfaced {total} finding(s) at grade={grade}, "
                    "but none were IDOR candidates, exploit_view rows, or "
                    "high-priority endpoints. The registry only tracks "
                    "registry-worthy findings — review the HTML dashboard "
                    "for the raw findings list."
                )
            actions.append(
                "For real bug-hunting, capture an authenticated session "
                "(--cookie) and re-scan against an in-scope authenticated "
                "section of the target."
            )
        else:
            actions.append(
                "Workspace empty. Run a scan: ghostmap <target> -w <program>"
            )
    return actions


def _ingest_evidence_file(
    src_path: str, dest_dir: str, kind: str, max_chars: int
) -> Dict[str, Any]:
    """
    Copy a raw evidence file into the workspace evidence dir and produce
    a sanitized preview record for the registry.
    """
    if not os.path.exists(src_path):
        raise FileNotFoundError(f"evidence source not found: {src_path}")
    timestamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    dest_name = f"{timestamp}_{kind}_{os.path.basename(src_path)}"
    dest_path = os.path.join(dest_dir, dest_name)
    shutil.copyfile(src_path, dest_path)

    with open(src_path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    payload = sanitize_evidence_text(raw, max_chars=max_chars)
    payload["original_path"] = src_path
    payload["workspace_path"] = dest_path
    return payload


def _next_bundle_id(workspace: Workspace, finding_id: str) -> str:
    doc = workspace.load_findings()
    entry = (doc.get("findings") or {}).get(finding_id) or {}
    bundles = (entry.get("verification") or {}).get("evidence_bundles") or []
    return f"EV-{len(bundles) + 1:03d}"


def _find_fid_by_target(doc: Dict[str, Any], target: str) -> Optional[str]:
    """Find the F-### whose target matches a legacy item's target."""
    if not target:
        return None
    findings = doc.get("findings") or {}
    for fid, entry in findings.items():
        if entry.get("target") == target:
            return fid
    # Fallback: match by normalized target
    from core.workspace import _normalize_target
    norm = _normalize_target(target)
    if not norm:
        return None
    for fid, entry in findings.items():
        if entry.get("target_normalized") == norm:
            return fid
    return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
