"""
Scope authorization gate.

Loads a per-program scope config (YAML) and provides a single
predicate for "is this URL in scope" plus permission flags that
gate active behaviors (route probing, IDOR mutation, authenticated
scanning).

When no scope file is loaded, the gate is permissive — every URL
is in scope and all permissions default to True. This preserves
existing CLI behavior for solo testing on owned assets.

Usage:
    scope = Scope.load("path/to/meesho.yaml")
    if scope.is_in_scope(url):
        ...
    if scope.permits("active_idor_testing"):
        ...
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Pattern
from urllib.parse import urlparse

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


_DEFAULT_PERMISSIONS = {
    "active_idor_testing": True,
    "hidden_route_probing": True,
    "authenticated_scanning": True,
}


@dataclass
class Scope:
    program: str = "unspecified"
    platform: str = "unspecified"
    in_scope_hosts: List[str] = field(default_factory=list)
    in_scope_patterns: List[Pattern[str]] = field(default_factory=list)
    out_of_scope_hosts: List[str] = field(default_factory=list)
    out_of_scope_path_patterns: List[Pattern[str]] = field(default_factory=list)
    permissions: dict = field(default_factory=lambda: dict(_DEFAULT_PERMISSIONS))
    notes: str = ""
    _loaded_from: Optional[str] = None

    # ---- factory ---------------------------------------------------------

    @classmethod
    def permissive(cls) -> "Scope":
        """No scope file provided. Everything is in scope, all permissions on."""
        return cls()

    @classmethod
    def load(cls, path: str) -> "Scope":
        """Load a YAML scope file. Raises on parse errors or missing PyYAML."""
        if yaml is None:
            raise RuntimeError(
                "PyYAML is required to load scope files. "
                "Install with: pip install pyyaml"
            )
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}

        in_scope = raw.get("in_scope") or {}
        out_of_scope = raw.get("out_of_scope") or {}
        perms = dict(_DEFAULT_PERMISSIONS)
        perms.update(raw.get("permissions") or {})

        instance = cls(
            program=str(raw.get("program", "unspecified")),
            platform=str(raw.get("platform", "unspecified")),
            in_scope_hosts=list(in_scope.get("hosts") or []),
            in_scope_patterns=[
                re.compile(p) for p in (in_scope.get("url_patterns") or [])
            ],
            out_of_scope_hosts=list(out_of_scope.get("hosts") or []),
            out_of_scope_path_patterns=[
                re.compile(p) for p in (out_of_scope.get("path_patterns") or [])
            ],
            permissions=perms,
            notes=str(raw.get("notes", "")),
            _loaded_from=path,
        )
        return instance

    # ---- predicates ------------------------------------------------------

    @property
    def is_permissive(self) -> bool:
        """True when no scope file was loaded — gate accepts everything."""
        return self._loaded_from is None and not self.in_scope_hosts

    def is_in_scope(self, url: str) -> bool:
        """
        True if the URL passes the authorization gate.

        Logic:
          - Permissive mode (no scope file): always True.
          - Otherwise: host must match in_scope_hosts AND
            not match out_of_scope_hosts AND
            path must not match any out_of_scope_path_patterns.
          - in_scope_patterns, if present, override the host check
            and let you whitelist specific URL shapes regardless
            of host (use carefully).
        """
        if self.is_permissive:
            return True
        if not url:
            return False

        try:
            parsed = urlparse(url)
        except (ValueError, TypeError):
            return False

        host = (parsed.netloc or "").lower()
        path = parsed.path or ""

        # Out-of-scope checks come first — explicit deny wins.
        if self._host_matches(host, self.out_of_scope_hosts):
            return False
        if any(p.search(path) for p in self.out_of_scope_path_patterns):
            return False

        # URL-pattern allowlist (rarely used, but useful for narrow programs).
        if self.in_scope_patterns and any(p.search(url) for p in self.in_scope_patterns):
            return True

        return self._host_matches(host, self.in_scope_hosts)

    def permits(self, action: str) -> bool:
        """
        Check whether an action category is permitted.

        Known actions:
          - active_idor_testing
          - hidden_route_probing
          - authenticated_scanning

        Unknown actions default to True so adding a new gated behavior
        in code doesn't silently break existing scope files.
        """
        return bool(self.permissions.get(action, True))

    def reason_blocked(self, url: str) -> str:
        """Human-readable explanation for why a URL was blocked. For logging."""
        if self.is_permissive:
            return ""
        if not url:
            return "empty URL"

        try:
            parsed = urlparse(url)
        except (ValueError, TypeError):
            return "unparseable URL"

        host = (parsed.netloc or "").lower()
        path = parsed.path or ""

        if self._host_matches(host, self.out_of_scope_hosts):
            return f"host {host!r} explicitly out of scope"
        for p in self.out_of_scope_path_patterns:
            if p.search(path):
                return f"path matches out-of-scope pattern {p.pattern!r}"
        if not self._host_matches(host, self.in_scope_hosts):
            return f"host {host!r} not in scope for program {self.program!r}"
        return ""

    # ---- helpers ---------------------------------------------------------

    @staticmethod
    def _host_matches(host: str, patterns: List[str]) -> bool:
        """
        Match a host against a list of patterns.
        Each pattern is either an exact host or a wildcard like '*.example.com'.
        """
        if not host:
            return False
        for raw in patterns:
            pattern = raw.lower().strip()
            if not pattern:
                continue
            if pattern.startswith("*."):
                suffix = pattern[1:]  # ".example.com"
                if host == pattern[2:] or host.endswith(suffix):
                    return True
            elif host == pattern:
                return True
        return False

    def summary(self) -> str:
        """One-line description for log output at scan start."""
        if self.is_permissive:
            return "scope: permissive (no scope file)"
        perms_off = [k for k, v in self.permissions.items() if not v]
        perms_str = (
            f"; gated: {', '.join(sorted(perms_off))}" if perms_off else ""
        )
        return (
            f"scope: {self.program} ({self.platform}); "
            f"{len(self.in_scope_hosts)} in-scope hosts, "
            f"{len(self.out_of_scope_hosts)} out-of-scope hosts"
            f"{perms_str}"
        )
