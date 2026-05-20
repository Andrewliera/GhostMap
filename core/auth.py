"""
Runtime auth/header helpers.

These helpers keep authenticated scanning explicit and scope-gated. They do
not persist secrets to config files; callers pass values at runtime via CLI.
"""

from __future__ import annotations

from typing import Iterable, Dict, List


SENSITIVE_HEADER_NAMES = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-session-id",
    "x-csrf-token",
    "x-csrftoken",
    "proxy-authorization",
}

# Patterns we redact inside POST bodies and query strings.
_FIELD_RE = __import__("re").compile(
    r'(?i)("?(?:token|access_token|refresh_token|authorization|session|secret|'
    r'password|passwd|api_key|apikey|client_secret|csrf_token|otp)"?\s*[:=]\s*)'
    r'("?)[^\s&",}]+("?)'
)
_QUERY_RE = __import__("re").compile(
    r'(?i)(&|\?|^)(token|access_token|refresh_token|auth|authorization|'
    r'session|secret|password|api_key|apikey|key)=([^&\s]+)'
)
_BEARER_RE = __import__("re").compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")
_BASIC_RE = __import__("re").compile(r"(?i)\bBasic\s+[A-Za-z0-9._\-+/=]{8,}")


def parse_header_args(values: Iterable[str] | None) -> Dict[str, str]:
    """Parse repeated CLI header args in ``Name: value`` form."""
    headers: Dict[str, str] = {}
    for raw in values or []:
        if not raw:
            continue
        if ":" not in raw:
            raise ValueError(f"header must be in 'Name: value' form: {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            raise ValueError(f"header name cannot be empty: {raw!r}")
        headers[name] = value
    return headers


def build_auth_headers(
    cookie: str | None = None,
    auth_header: str | None = None,
    extra_headers: Iterable[str] | None = None,
) -> Dict[str, str]:
    """Build runtime headers from CLI auth options."""
    headers = parse_header_args(extra_headers)
    if cookie:
        headers["Cookie"] = cookie
    if auth_header:
        headers["Authorization"] = auth_header
    return headers


def redact_headers(headers: Dict[str, str] | None) -> Dict[str, str]:
    """Return headers safe to store in reports."""
    safe: Dict[str, str] = {}
    for name, value in (headers or {}).items():
        if name.lower() in SENSITIVE_HEADER_NAMES:
            safe[name] = "<redacted>"
        else:
            safe[name] = value
    return safe


def auth_header_summary(headers: Dict[str, str] | None) -> List[str]:
    """Human-readable list of auth-related header names in use."""
    present = []
    lower = {k.lower(): k for k in (headers or {})}
    for name in ("authorization", "cookie", "x-api-key"):
        if name in lower:
            present.append(lower[name])
    return present


def redact_post_data(body: str | None) -> str | None:
    """
    Redact secrets in a request body before it ends up in scan JSON.
    Handles JSON bodies, form-encoded bodies, and querystring fragments.
    Returns None for None input so this is safe to call unconditionally.
    """
    if not body:
        return body
    text = body if isinstance(body, str) else str(body)
    text = _BEARER_RE.sub("Bearer <redacted>", text)
    text = _BASIC_RE.sub("Basic <redacted>", text)
    # JSON / form field redaction: "token":"abc" → "token":"<redacted>"
    text = _FIELD_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>{m.group(3)}", text)
    # Querystring-style redaction inside form-encoded bodies
    text = _QUERY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=<redacted>", text)
    return text
