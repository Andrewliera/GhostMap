import re
import json
from urllib.parse import urlparse, parse_qs

from analyzer import noise as _noise


class ResponseAnalyzer:
    def analyze(self, network):
        findings = []
        endpoints = []
        seen_endpoints = set()
        request_by_url = self.build_request_index(network)

        for call in network:
            if call.get("type") != "response":
                continue

            url = call.get("url", "")

            if self.is_noise_url(url):
                continue

            normalized_url = self.normalize_endpoint_url(url)

            if normalized_url in seen_endpoints:
                continue

            seen_endpoints.add(normalized_url)

            status = call.get("status")
            content_type = call.get("content_type", "")
            body = call.get("body_preview", "")

            signals = self.extract_signals(status, content_type, body)

            request_info = request_by_url.get(url) or request_by_url.get(normalized_url) or {}

            endpoint = {
                "url": normalized_url,
                "raw_url": url,
                "status": status,
                "content_type": content_type,
                "classification": self.classify_endpoint(
                    normalized_url, content_type, body
                ),
                "params": self.extract_params(url),
                "signals": signals,
                "request": request_info,
            }

            endpoints.append(endpoint)

            if self.looks_like_json_data(content_type, body):
                findings.append(
                    {
                        "type": "json_response_detected",
                        "url": normalized_url,
                        "raw_url": url,
                        "severity": "INFO",
                        "detail": "Endpoint returned JSON-like data",
                    }
                )

            classification = endpoint["classification"]

            if (
                "strong_sensitive_words" in signals
                and classification != "unknown"
                and not self.is_low_value_sensitive_context(url)
            ):
                findings.append(
                    {
                        "type": "sensitive_response_content",
                        "url": normalized_url,
                        "raw_url": url,
                        "severity": "HIGH",
                        "detail": "Response preview contains strong sensitive-looking keywords",
                    }
                )

            elif (
                "weak_sensitive_words" in signals
                and endpoint["classification"] != "unknown"
                and not self.is_low_value_sensitive_context(url)
            ):
                findings.append(
                    {
                        "type": "weak_sensitive_response_content",
                        "url": normalized_url,
                        "raw_url": url,
                        "severity": "INFO",
                        "detail": "Response preview contains weak sensitive-looking keywords",
                    }
                )

            if status in [401, 403]:
                findings.append(
                    {
                        "type": "auth_protected_endpoint",
                        "url": normalized_url,
                        "raw_url": url,
                        "severity": "INFO",
                        "detail": "Endpoint returned auth-related status",
                    }
                )

        return {
            "response_findings": findings,
            "endpoints": endpoints,
        }

    def build_request_index(self, network):
        requests = {}
        for call in network:
            if call.get("type") != "request":
                continue
            url = call.get("url", "")
            if not url:
                continue
            info = {
                "url": url,
                "method": call.get("method", "GET"),
                "headers": call.get("headers", {}),
                "post_data": call.get("post_data"),
                "resource_type": call.get("resource_type"),
            }
            requests[url] = info
            requests[self.normalize_endpoint_url(url)] = info
        return requests

    def classify_endpoint(self, url, content_type, body):
        lower_url = url.lower()
        lower_body = body.lower()

        if "cdn.contentful.com" in lower_url:
            return "content-api"

        if any(
            x in lower_url for x in ["analytics", "bulklog", "telemetry", "panorama"]
        ):
            return "analytics"

        if any(x in lower_url for x in ["auth", "token", "session", "login", "member"]):
            return "auth/session"

        if any(x in lower_url for x in ["admin", "internal", "staff", "console"]):
            return "privileged"

        if any(x in lower_url for x in ["config", "settings", "tag-manager"]):
            return "config"

        if "graphql" in lower_url:
            return "graphql"

        if "tracker" in lower_url:
            return "analytics"

        if "application/json" in content_type:
            return "json-api"

        if any(x in lower_body for x in ["not found", "404"]):
            return "not-found"

        return "unknown"

    def extract_params(self, url):
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)

        params = []

        for key, values in qs.items():
            value = values[0] if values else ""

            params.append(
                {
                    "name": key,
                    "value_preview": value[:80],
                    "kind": self.classify_param(key, value),
                }
            )

        return params

    def classify_param(self, key, value):
        lower_key = key.lower()

        if any(x in lower_key for x in ["token", "auth", "key", "secret"]):
            return "token_like"

        if any(x in lower_key for x in ["id", "user", "member", "account", "site"]):
            return "identifier"

        if len(value) >= 24:
            return "long_value"

        return "generic"

    def extract_signals(self, status, content_type, body):
        signals = []

        if status:
            signals.append("status_{}".format(status))

        if "application/json" in content_type:
            signals.append("json")

        sensitivity = self.detect_sensitive_words(body)

        if sensitivity["strong"]:
            signals.append("strong_sensitive_words")

        if sensitivity["weak"]:
            signals.append("weak_sensitive_words")

        if "not found" in body.lower() or "404" in body.lower():
            signals.append("not_found_template")

        return signals

    def looks_like_json_data(self, content_type, body):
        if "application/json" in content_type:
            return True

        try:
            json.loads(body)
            return True
        except (json.JSONDecodeError, TypeError, ValueError):
            return False

    def detect_sensitive_words(self, body):
        lower = (body or "").lower()

        strong_keywords = [
            "token",
            "secret",
            "password",
            "api_key",
            "apikey",
            "authorization",
            "session",
        ]

        weak_keywords = [
            "email",
            "user_id",
            "member_id",
        ]

        return {
            "strong": any(k in lower for k in strong_keywords),
            "weak": any(k in lower for k in weak_keywords),
        }

    def is_noise_url(self, url):
        """Delegates to analyzer.noise for canonical third-party detection."""
        return _noise.is_third_party_noise(url)

    def contains_sensitive_words(self, body):
        sensitivity = self.detect_sensitive_words(body)
        return sensitivity["strong"] or sensitivity["weak"]

    def is_low_value_sensitive_context(self, url):
        lower = (url or "").lower()

        low_value_patterns = [
            "/translations/",
            "/common.config",
            "/common.common",
            "/common.uikit",
            "/frontend/",
            ".json?v=",
        ]

        return any(pattern in lower for pattern in low_value_patterns)

    def normalize_endpoint_url(self, url):
        normalized = url or ""

        normalized = re.sub(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "{uuid}",
            normalized,
            flags=re.IGNORECASE,
        )

        normalized = re.sub(r"token=[^&]+", "token={token}", normalized)
        normalized = re.sub(r"key=[^&]+", "key={key}", normalized)
        normalized = re.sub(r"pb=[^&]+", "pb={pb}", normalized)

        return normalized
