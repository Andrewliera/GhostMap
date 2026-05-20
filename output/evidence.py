"""Sanitized evidence capture for GhostMap bug bounty workflow items.

Evidence capture is intentionally conservative. It stores sanitized request and
response previews inside the scan JSON so report drafts can reference evidence
without preserving secrets or large response bodies.
"""

from __future__ import annotations

import hashlib
import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from output.bounty_report import build_workflow, resolve_workflow_item
from output.verification import save_scan


Scan = Dict[str, Any]

DEFAULT_MAX_CHARS = 6000

_SECRET_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:authorization|cookie|set-cookie|x-api-key|api-key|apikey|access-token|refresh-token)\s*:\s*).*$"
)
_SECRET_FIELD_RE = re.compile(
    r'(?i)("?(?:token|access_token|refresh_token|authorization|session|secret|password|passwd|api_key|apikey|client_secret)"?\s*[:=]\s*)("?)[^\s&",}]+("?)'
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")
_BASIC_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9._\-+/=]{8,}")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|auth|authorization|session|secret|password|api_key|apikey|key)=)[^&\s]+"
)


def add_evidence_bundle(
    scan: Scan,
    finding: str,
    request_path: Optional[str] = None,
    response_path: Optional[str] = None,
    note: Optional[str] = None,
    label: Optional[str] = None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> Scan:
    """Return a copy of *scan* with a sanitized evidence bundle attached."""
    workflow = build_workflow(scan)
    item = resolve_workflow_item(workflow, finding)
    if not item:
        raise ValueError(f"No workflow item found for finding {finding!r}")

    if not request_path and not response_path and not note:
        raise ValueError("Provide --request, --response, or --note to attach evidence")

    updated = deepcopy(scan)
    verification = updated.setdefault("verification", {})
    item_id = item["id"]
    entry = verification.setdefault(item_id, _new_entry(item))
    entry.setdefault("notes", [])
    entry.setdefault("evidence", [])
    entry.setdefault("evidence_bundles", [])
    entry.setdefault("history", [])

    bundle: Dict[str, Any] = {
        "id": f"EV-{len(entry.get('evidence_bundles') or []) + 1:03d}",
        "at": _now(),
        "label": label or "sanitized request/response evidence",
        "note": note or "",
        "request": None,
        "response": None,
    }

    if request_path:
        bundle["request"] = _read_and_sanitize_file(request_path, max_chars=max_chars)
    if response_path:
        bundle["response"] = _read_and_sanitize_file(response_path, max_chars=max_chars)

    entry["evidence_bundles"].append(bundle)
    entry["evidence"].append(
        {
            "at": bundle["at"],
            "value": f"{bundle['id']}: {bundle['label']}",
        }
    )
    if note:
        entry["notes"].append({"at": bundle["at"], "text": note})

    entry["updated_at"] = _now()
    entry["history"].append(
        {
            "at": _now(),
            "evidence_bundle": bundle["id"],
            "label": bundle["label"],
            "request_path": request_path or "",
            "response_path": response_path or "",
        }
    )
    return updated


def render_evidence_markdown(scan: Scan, finding: Optional[str] = None) -> str:
    """Render stored evidence bundles as markdown."""
    workflow = build_workflow(scan)
    items = workflow.get("items") or []
    if finding:
        item = resolve_workflow_item(workflow, finding)
        if not item:
            raise ValueError(f"No workflow item found for finding {finding!r}")
        items = [item]

    lines = ["# GhostMap Evidence", ""]
    for item in items:
        bundles = item.get("evidence_bundles") or []
        lines.append(f"## {item.get('id')} — {_md(item.get('target'))}")
        lines.append("")
        if not bundles:
            lines.append("No sanitized evidence bundles attached.")
            lines.append("")
            continue
        for bundle in bundles:
            lines.append(f"### {bundle.get('id')} — {_md(bundle.get('label'))}")
            if bundle.get("note"):
                lines.append(f"Note: {_md(bundle.get('note'))}")
            lines.append("")
            for kind in ("request", "response"):
                part = bundle.get(kind)
                if not part:
                    continue
                lines.append(f"#### Sanitized {kind}")
                lines.append("")
                lines.append(f"- Source: `{_code(part.get('path'))}`")
                lines.append(f"- SHA-256: `{_code(part.get('sha256'))}`")
                if part.get("truncated"):
                    lines.append(f"- Preview truncated to {part.get('max_chars')} chars")
                lines.append("")
                lines.append("```text")
                lines.append(part.get("sanitized_preview") or "")
                lines.append("```")
                lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def sanitize_evidence_text(text: str, max_chars: int = DEFAULT_MAX_CHARS) -> Dict[str, Any]:
    """Return a sanitized preview and metadata for request/response text."""
    original = text or ""
    sanitized = _SECRET_HEADER_RE.sub(lambda m: m.group(1) + "<redacted>", original)
    sanitized = _BEARER_RE.sub("Bearer <redacted>", sanitized)
    sanitized = _BASIC_RE.sub("Basic <redacted>", sanitized)
    sanitized = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + "<redacted>", sanitized)
    sanitized = _SECRET_FIELD_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>{m.group(3)}", sanitized)

    truncated = len(sanitized) > max_chars
    preview = sanitized[:max_chars]
    return {
        "sha256": hashlib.sha256(original.encode("utf-8", errors="replace")).hexdigest(),
        "original_length": len(original),
        "sanitized_length": len(sanitized),
        "truncated": truncated,
        "max_chars": max_chars,
        "sanitized_preview": preview,
    }


def save_evidence_update(path: str, scan: Scan) -> str:
    return save_scan(path, scan)


def _read_and_sanitize_file(path: str, max_chars: int) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    payload = sanitize_evidence_text(raw, max_chars=max_chars)
    payload["path"] = path
    return payload


def _new_entry(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": item.get("id"),
        "target": item.get("target", ""),
        "source": item.get("source", ""),
        "status": "testing",
        "created_at": _now(),
        "updated_at": _now(),
        "notes": [],
        "evidence": [],
        "evidence_bundles": [],
        "history": [],
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _md(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def _code(value: Any) -> str:
    return str(value or "").replace("`", "'")
