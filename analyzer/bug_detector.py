import requests


class BugDetector:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def run(self, prioritized_endpoints):
        bugs = []

        for endpoint in prioritized_endpoints[:5]:
            url = endpoint.get("url", "")
            if self.is_static_or_public_config(url):
                continue
            classification = endpoint.get("classification", "unknown")

            if not url:
                continue

            if classification not in [
                "auth/session",
                "json-api",
                "content-api",
                "config",
                "privileged",
            ]:
                continue

            result = self.check_public_access(url, classification)

            if result:
                bugs.append(result)

        return bugs

    def check_public_access(self, url, classification):
        baseline = self.fetch(url)
        no_auth = self.fetch(
            url,
            headers={
                "User-Agent": "GhostMap-BugDetector/0.1",
            },
        )

        if not baseline or not no_auth:
            return None

        if baseline.get("error") or no_auth.get("error"):
            return None

        # Ensure baseline_length is always an integer
        baseline_length = (
            int(baseline.get("length", 0)) if baseline and baseline.get("length") else 0
        )
        if baseline_length < 20:
            return None

        baseline_status = baseline.get("status")
        no_auth_status = no_auth.get("status")

        if no_auth_status == 200 and baseline_status == 200:
            if self.is_likely_public(url):
                return None
            return {
                "type": "public_endpoint_access",
                "severity": "INFO",
                "confidence": "LOW",
                "url": url,
                "classification": classification,
                "evidence": [
                    "Endpoint returned HTTP 200 without authentication context.",
                    "Manual review required to determine if data is sensitive.",
                ],
                "baseline": baseline,
                "observed": no_auth,
            }

        if baseline_status in [401, 403] and no_auth_status == 200:
            return {
                "type": "auth_behavior_change",
                "severity": "MEDIUM",
                "confidence": "MEDIUM",
                "url": url,
                "classification": classification,
                "evidence": [
                    f"Baseline status was {baseline_status}.",
                    "Unauthenticated request returned HTTP 200.",
                    "This may indicate inconsistent access control.",
                ],
                "baseline": baseline,
                "observed": no_auth,
            }

        return None

    def fetch(self, url, headers=None):
        try:
            response = requests.get(
                url,
                timeout=self.timeout,
                allow_redirects=True,
                headers=headers
                or {
                    "User-Agent": "GhostMap-BugDetector/0.1",
                },
            )

            body = response.text or ""

            return {
                "status": response.status_code,
                "length": len(body),
                "content_type": response.headers.get("content-type", ""),
                "preview": body[:300],
            }

        except Exception as e:
            return {
                "error": str(e),
            }

    def is_static_or_public_config(self, url):
        lower = (url or "").lower()

        public_patterns = [
            "/api/translations/",
            "/translations/",
            "/resources/v1/app/assets/",
            ".js",
            ".css",
            ".json?v=",
        ]

        return any(p in lower for p in public_patterns)

    def is_likely_public(self, url):
        lower = (url or "").lower()

        public_patterns = [
            "/translations/",
            "/assets/",
            "/sdui/",
            "/templates/",
            "/socials",
            ".json",
        ]

        return any(p in lower for p in public_patterns)
