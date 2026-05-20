"""
Workspace runtime.

A workspace is a directory under workspaces/<program>/ holding everything
for one bug bounty engagement: scope file, scans, reports, evidence, and
the cross-scan findings registry that keeps verification IDs stable.

This module owns:
  - Workspace.create / load / list_all
  - paths (scans/, reports/, evidence/F-###/)
  - findings.json read/write with stable content-hashed IDs
  - registering scan results into the registry
  - reading and updating verification state via stable IDs

It does not own:
  - rendering reports (delegates to output.bounty_report / output.html_report)
  - sanitizing evidence (delegates to output.evidence)
  - running scans (cli.py orchestrates)

Design:
  - findings.json is small and human-readable; we never expect it to be
    larger than a few hundred KB. No DB, no SQLite, no schema migrations.
  - All IDs are stable. F-a3f1c8 means the same finding across every scan.
  - All paths are computed from the workspace root; no absolute paths
    persisted to disk except for evidence file source paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse


WORKSPACES_DIR = "workspaces"
FINDINGS_FILE = "findings.json"
SCOPE_FILE = "scope.yaml"


# Path component patterns we normalize to {id} when building fingerprints
# so that /api/orders/123 and /api/orders/456 fingerprint to the same key.
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_NUMERIC_ID_RE = re.compile(r"\b\d{3,}\b")


# ---------------------------------------------------------------------------
# Workspace dataclass
# ---------------------------------------------------------------------------


@dataclass
class Workspace:
    program: str
    root: str  # absolute path to workspaces/<program>/

    # ---- factory ---------------------------------------------------------

    @classmethod
    def create(cls, program: str, scope_file: Optional[str] = None,
               base_dir: str = WORKSPACES_DIR) -> "Workspace":
        """Initialize a new workspace directory tree."""
        if not _is_valid_program_name(program):
            raise ValueError(
                f"invalid program name {program!r}: use lowercase letters, "
                f"digits, hyphens, and underscores only"
            )
        root = os.path.abspath(os.path.join(base_dir, program))
        if os.path.isdir(root):
            raise FileExistsError(f"workspace already exists: {root}")

        os.makedirs(os.path.join(root, "scans"), exist_ok=True)
        os.makedirs(os.path.join(root, "reports"), exist_ok=True)
        os.makedirs(os.path.join(root, "evidence"), exist_ok=True)

        if scope_file:
            shutil.copyfile(scope_file, os.path.join(root, SCOPE_FILE))

        # Empty notes file as a placeholder users can edit freely.
        notes_path = os.path.join(root, "notes.md")
        if not os.path.exists(notes_path):
            with open(notes_path, "w", encoding="utf-8") as f:
                f.write(f"# {program} engagement notes\n\n")

        ws = cls(program=program, root=root)
        ws._save_findings({
            "program": program,
            "platform": _infer_platform_from_scope(ws.scope_path),
            "created_at": _now(),
            "updated_at": _now(),
            "findings": {},
        })
        return ws

    @classmethod
    def load(cls, program: str, base_dir: str = WORKSPACES_DIR) -> "Workspace":
        """Load an existing workspace. Raises FileNotFoundError if missing."""
        root = os.path.abspath(os.path.join(base_dir, program))
        if not os.path.isdir(root):
            raise FileNotFoundError(f"workspace not found: {root}")
        return cls(program=program, root=root)

    @classmethod
    def list_all(cls, base_dir: str = WORKSPACES_DIR) -> List["Workspace"]:
        """List every workspace under the base directory."""
        if not os.path.isdir(base_dir):
            return []
        out: List["Workspace"] = []
        for entry in sorted(os.listdir(base_dir)):
            sub = os.path.join(base_dir, entry)
            if not os.path.isdir(sub):
                continue
            # Anything containing findings.json counts as a workspace.
            if os.path.exists(os.path.join(sub, FINDINGS_FILE)):
                out.append(cls(program=entry, root=os.path.abspath(sub)))
        return out

    # ---- paths -----------------------------------------------------------

    @property
    def scope_path(self) -> str:
        return os.path.join(self.root, SCOPE_FILE)

    @property
    def findings_path(self) -> str:
        return os.path.join(self.root, FINDINGS_FILE)

    @property
    def scans_dir(self) -> str:
        return os.path.join(self.root, "scans")

    @property
    def reports_dir(self) -> str:
        return os.path.join(self.root, "reports")

    @property
    def evidence_dir(self) -> str:
        return os.path.join(self.root, "evidence")

    def evidence_dir_for(self, finding_id: str) -> str:
        """Per-finding evidence subdirectory (created on demand)."""
        path = os.path.join(self.evidence_dir, finding_id)
        os.makedirs(path, exist_ok=True)
        return path

    # ---- scan I/O --------------------------------------------------------

    def save_scan(self, scan: Dict[str, Any], target_url: str) -> str:
        """Persist a scan JSON into scans/, return the path written."""
        timestamp = datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
        slug = _slug_for_url(target_url)
        filename = f"{timestamp}__{slug}.json"
        path = os.path.join(self.scans_dir, filename)
        os.makedirs(self.scans_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(scan, f, indent=2)
        return path

    def latest_scan_path(self) -> Optional[str]:
        """Most recent scan JSON path, or None if no scans yet."""
        if not os.path.isdir(self.scans_dir):
            return None
        scans = [
            os.path.join(self.scans_dir, f)
            for f in os.listdir(self.scans_dir)
            if f.endswith(".json")
        ]
        if not scans:
            return None
        scans.sort()  # ISO-format timestamps in filenames sort chronologically
        return scans[-1]

    def list_scans(self) -> List[str]:
        if not os.path.isdir(self.scans_dir):
            return []
        return sorted(
            os.path.join(self.scans_dir, f)
            for f in os.listdir(self.scans_dir)
            if f.endswith(".json")
        )

    # ---- findings registry ----------------------------------------------

    def load_findings(self) -> Dict[str, Any]:
        """Load the registry. Returns the full document dict."""
        if not os.path.exists(self.findings_path):
            # Bootstrap a registry if someone deleted it
            return {
                "program": self.program,
                "platform": _infer_platform_from_scope(self.scope_path),
                "created_at": _now(),
                "updated_at": _now(),
                "findings": {},
            }
        with open(self.findings_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_findings(self, doc: Dict[str, Any]) -> None:
        doc["updated_at"] = _now()
        os.makedirs(self.root, exist_ok=True)
        with open(self.findings_path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)

    def register_scan(self, scan: Dict[str, Any], scan_id: str) -> Dict[str, Any]:
        """
        Walk a scan's findings/IDOR/exploit_view and register each one in
        the registry under a stable hashed ID. Returns the updated doc.

        Findings already known stay at their existing ID and have their
        last_seen_scan updated. New findings get a fresh ID minted from
        the fingerprint.

        Even when no findings qualify for the registry (e.g. a clean scan
        of a static site), we still record the scan in `scans_log` so
        `workspace info` can show that something ran.
        """
        doc = self.load_findings()
        registry: Dict[str, Any] = doc.setdefault("findings", {})
        scans_log: List[Dict[str, Any]] = doc.setdefault("scans_log", [])
        # Build reverse lookup by fingerprint so we can dedupe across scans.
        by_fingerprint: Dict[str, str] = {
            entry["fingerprint"]: fid
            for fid, entry in registry.items()
            if isinstance(entry, dict) and entry.get("fingerprint")
        }

        registered_this_scan: List[str] = []

        for raw in _iter_finding_candidates(scan):
            fp = _fingerprint(raw)
            if not fp:
                continue
            fid = by_fingerprint.get(fp)
            if fid is None:
                fid = _id_from_fingerprint(fp, taken=set(registry.keys()))
                registry[fid] = {
                    "id": fid,
                    "fingerprint": fp,
                    "first_seen_scan": scan_id,
                    "last_seen_scan": scan_id,
                    "target": raw.get("target") or raw.get("url") or "",
                    "target_normalized": _normalize_target(
                        raw.get("target") or raw.get("url") or ""
                    ),
                    "type": raw.get("type") or raw.get("source") or "unknown",
                    "severity": raw.get("severity") or "INFO",
                    "source": raw.get("source") or "",
                    "verification": _new_verification(),
                }
                by_fingerprint[fp] = fid
            else:
                registry[fid]["last_seen_scan"] = scan_id
                # Bump severity if the new sighting is higher (rare but possible).
                if _sev_rank(raw.get("severity")) > _sev_rank(registry[fid].get("severity")):
                    registry[fid]["severity"] = raw.get("severity") or registry[fid]["severity"]
            registered_this_scan.append(fid)

        # Record the scan itself in the audit log.
        scans_log.append({
            "scan_id": scan_id,
            "at": _now(),
            "target_url": (scan.get("pages") or [{}])[0].get("url", ""),
            "findings_registered": registered_this_scan,
            "total_findings_in_scan": len(scan.get("findings") or []),
            "risk_grade": (scan.get("risk_summary") or {}).get("grade", ""),
            "risk_score": (scan.get("risk_summary") or {}).get("score", 0),
            "risk_finding_count": (scan.get("risk_summary") or {}).get(
                "finding_count",
                len(scan.get("findings") or []),
            ),
        })

        self._save_findings(doc)
        return doc

    def update_verification(
        self,
        finding_id: str,
        status: Optional[str] = None,
        note: Optional[str] = None,
        evidence: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Apply a verification update to a registry entry."""
        doc = self.load_findings()
        registry = doc.get("findings") or {}
        entry = registry.get(finding_id)
        if not entry:
            raise ValueError(f"finding not in registry: {finding_id!r}")
        v = entry.setdefault("verification", _new_verification())

        event: Dict[str, Any] = {"at": _now()}
        if status is not None:
            v["status"] = status
            event["status"] = status
        if note:
            v.setdefault("notes", []).append({"at": _now(), "text": note})
            event["note"] = note
        for ev in (evidence or []):
            ev = str(ev).strip()
            if ev:
                v.setdefault("evidence", []).append({"at": _now(), "value": ev})
                event.setdefault("evidence", []).append(ev)

        v["updated_at"] = _now()
        v.setdefault("history", []).append(event)
        self._save_findings(doc)
        return entry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_valid_program_name(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name or ""))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _slug_for_url(url: str) -> str:
    """Filename-safe slug for a URL, no scheme, no path separators."""
    if not url:
        return "scan"
    s = url
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    # Replace anything that's not safe in a filename
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", s)
    return s.strip("_")[:80] or "scan"


def _infer_platform_from_scope(scope_path: str) -> str:
    """Cheap parse of platform: line out of YAML without importing yaml."""
    try:
        with open(scope_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("platform:"):
                    return line.split(":", 1)[1].strip().split()[0]
    except (OSError, UnicodeDecodeError):
        pass
    return ""


def _new_verification() -> Dict[str, Any]:
    return {
        "status": "candidate",
        "updated_at": _now(),
        "notes": [],
        "evidence": [],
        "evidence_bundles": [],
        "history": [],
    }


def _sev_rank(sev: Optional[str]) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(
        (sev or "").upper(), 0
    )


# ---- fingerprinting -------------------------------------------------------


def _normalize_target(url: str) -> str:
    """
    Normalize a URL so that /orders/123 and /orders/456 collapse to the
    same canonical form for fingerprinting. Returns "" on parse error.
    """
    if not url:
        return ""
    try:
        parsed = urlparse(url)
    except (ValueError, TypeError):
        return ""
    host = (parsed.netloc or "").lower()
    path = parsed.path or "/"
    path = _UUID_RE.sub("{id}", path)
    path = _NUMERIC_ID_RE.sub("{id}", path)
    return f"{parsed.scheme}://{host}{path}"


def _fingerprint(raw: Dict[str, Any]) -> str:
    """
    Compute a stable fingerprint for a finding-like dict. Components:
      type :: normalized target :: distinguishing param/signal

    Returns "" if the dict can't be fingerprinted (caller should skip).
    """
    target = raw.get("target") or raw.get("url") or ""
    if not target:
        return ""
    norm = _normalize_target(target)
    if not norm:
        return ""

    ftype = raw.get("type") or raw.get("source") or "finding"

    # Distinguishing signal: parameter name for IDORs, finding type otherwise.
    signal = ""
    params = raw.get("params") or []
    if isinstance(params, list) and params:
        first = params[0]
        if isinstance(first, dict):
            signal = first.get("name") or first.get("kind") or ""
    if not signal:
        signal = raw.get("classification") or ""

    return f"{ftype}::{norm}::{signal}"


def _id_from_fingerprint(fingerprint: str, taken: Optional[set] = None) -> str:
    """
    Mint a workspace-stable ID from a fingerprint. Format: F-XXXXXX where
    XXXXXX is the first 6 hex chars of SHA-1. Collision probability inside
    one program is negligible, but we still avoid taken IDs by extending
    the prefix on conflict.
    """
    taken = taken or set()
    digest = hashlib.sha1(fingerprint.encode("utf-8")).hexdigest()
    for length in range(6, len(digest) + 1):
        candidate = f"F-{digest[:length]}"
        if candidate not in taken:
            return candidate
    # Fallback shouldn't be reachable
    return f"F-{digest}"


def _iter_finding_candidates(scan: Dict[str, Any]):
    """
    Yield finding-like dicts from a scan, normalized to a common shape.
    We pull from the same three sources as the existing workflow builder
    so the registry mirrors what the user sees in the workflow.
    """
    for row in scan.get("exploit_view") or []:
        yield {
            "source": "exploit_view",
            "type": "exploit_candidate",
            "target": row.get("target") or row.get("url") or "",
            "severity": row.get("severity"),
            "params": row.get("params") or [],
            "classification": row.get("classification") or "",
        }
    for cand in scan.get("idor_results") or []:
        yield {
            "source": "idor_results",
            "type": "idor_candidate",
            "target": cand.get("url") or "",
            "severity": cand.get("severity"),
            "params": cand.get("params") or [],
            "classification": cand.get("type") or "",
        }
    for ep in scan.get("prioritized_endpoints") or []:
        if (ep.get("score") or 0) < 8:
            continue
        yield {
            "source": "prioritized_endpoints",
            "type": "priority_endpoint",
            "target": ep.get("url") or "",
            "severity": ep.get("severity") or "INFO",
            "params": ep.get("params") or [],
            "classification": ep.get("classification") or "",
        }
