"""Verification tracking for GhostMap bug bounty workflow items.

This module records the human verification state of workflow items without
pretending that GhostMap confirmed a vulnerability by itself. The data is stored
inside the scan JSON under the top-level ``verification`` key so a report can
move from candidate -> testing -> confirmed/not_reportable -> reported/paid.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from output.bounty_report import build_workflow, resolve_workflow_item


Scan = Dict[str, Any]
VerificationEntry = Dict[str, Any]

ALLOWED_STATUSES = {
    "candidate",
    "needs_auth",
    "testing",
    "confirmed",
    "not_reportable",
    "reported",
    "paid",
}

_STATUS_LABELS = {
    "candidate": "Candidate",
    "needs_auth": "Needs authenticated testing",
    "testing": "Testing in progress",
    "confirmed": "Confirmed behavior",
    "not_reportable": "Not reportable",
    "reported": "Reported",
    "paid": "Paid / rewarded",
}


def load_scan(path: str) -> Scan:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_scan(path: str, scan: Scan) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(scan, f, indent=2)
        f.write("\n")
    return path


def update_verification(
    scan: Scan,
    finding: str,
    status: Optional[str] = None,
    note: Optional[str] = None,
    evidence: Optional[Iterable[str]] = None,
) -> Scan:
    """Return a copy of *scan* with a verification update applied."""
    workflow = build_workflow(scan)
    item = resolve_workflow_item(workflow, finding)
    if not item:
        raise ValueError(f"No workflow item found for finding {finding!r}")

    if status is not None and status not in ALLOWED_STATUSES:
        allowed = ", ".join(sorted(ALLOWED_STATUSES))
        raise ValueError(f"Invalid status {status!r}. Allowed statuses: {allowed}")

    updated = deepcopy(scan)
    verification = updated.setdefault("verification", {})
    item_id = item["id"]
    entry = verification.setdefault(item_id, _new_entry(item))

    # Preserve stable identifying fields even if the workflow is regenerated.
    entry.setdefault("id", item_id)
    entry.setdefault("target", item.get("target", ""))
    entry.setdefault("source", item.get("source", ""))
    entry.setdefault("created_at", _now())
    entry.setdefault("notes", [])
    entry.setdefault("evidence", [])
    entry.setdefault("history", [])

    changed = False
    event: Dict[str, Any] = {"at": _now()}

    if status is not None:
        entry["status"] = status
        event["status"] = status
        changed = True

    if note:
        note_obj = {"at": _now(), "text": note}
        entry.setdefault("notes", []).append(note_obj)
        event["note"] = note
        changed = True

    evidence_values = [str(e).strip() for e in (evidence or []) if str(e).strip()]
    if evidence_values:
        for ev in evidence_values:
            entry.setdefault("evidence", []).append({"at": _now(), "value": ev})
        event["evidence"] = evidence_values
        changed = True

    if not changed:
        # A no-op verify command should still initialize the item record, but
        # the history should make clear that no state was changed.
        event["note"] = "verification record initialized"

    entry["updated_at"] = _now()
    entry.setdefault("history", []).append(event)
    return updated


def list_verifications(scan: Scan) -> List[VerificationEntry]:
    """Return workflow items merged with any recorded verification state."""
    workflow = build_workflow(scan)
    verification = scan.get("verification") or {}
    rows: List[VerificationEntry] = []

    for item in workflow.get("items") or []:
        item_id = item.get("id")
        entry = verification.get(item_id, {}) if item_id else {}
        rows.append(
            {
                "id": item_id,
                "workflow_status": item.get("status"),
                "verification_status": entry.get("status", "candidate"),
                "status_label": status_label(entry.get("status", "candidate")),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "target": item.get("target"),
                "updated_at": entry.get("updated_at", ""),
                "notes_count": len(entry.get("notes") or []),
                "evidence_count": len(entry.get("evidence") or []),
            }
        )
    return rows


def render_verification_markdown(scan: Scan) -> str:
    rows = list_verifications(scan)
    lines: List[str] = []
    lines.append("# GhostMap Verification Tracker")
    lines.append("")
    lines.append("| ID | Verification | Workflow Status | Severity | Evidence | Notes | Target |")
    lines.append("|---|---|---|---:|---:|---:|---|")
    for row in rows:
        lines.append(
            "| "
            f"{_md(row.get('id'))} | "
            f"{_md(row.get('verification_status'))} | "
            f"{_md(row.get('workflow_status'))} | "
            f"{_md(row.get('severity'))} | "
            f"{row.get('evidence_count', 0)} | "
            f"{row.get('notes_count', 0)} | "
            f"{_md(row.get('target'))} |"
        )
    if not rows:
        lines.append("| — | candidate | no_workflow_items | INFO | 0 | 0 | No workflow items generated. |")
    return "\n".join(lines).rstrip() + "\n"


def status_label(status: str) -> str:
    return _STATUS_LABELS.get(status, status)


def _new_entry(item: Dict[str, Any]) -> VerificationEntry:
    return {
        "id": item.get("id"),
        "target": item.get("target", ""),
        "source": item.get("source", ""),
        "status": "candidate",
        "created_at": _now(),
        "updated_at": _now(),
        "notes": [],
        "evidence": [],
        "history": [],
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _md(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")
