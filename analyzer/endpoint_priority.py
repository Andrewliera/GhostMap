from typing import Any, Dict, List

from analyzer import noise as _noise


class EndpointPriorityAnalyzer:
    def prioritize(
        self, response_analysis: Dict[str, Any], findings: List[Dict[str, Any]]
    ):
        endpoints = response_analysis.get("endpoints", [])
        prioritized = []

        for endpoint in endpoints:
            url = endpoint.get("url", "")
            if self.is_static_asset(url):
                continue
            if self.is_low_value_config(url):
                continue
            if self.is_tracking_url(url):
                continue

            if "googleapis.com" in url:
                continue

            if endpoint["classification"] == "analytics":
                continue

            classification = endpoint.get("classification", "unknown")

            if classification == "analytics":
                continue

            status = endpoint.get("status")
            params = endpoint.get("params", [])
            signals = endpoint.get("signals", [])

            score = 0
            reasons = []

            if self.is_analytics(url):
                continue

            # Classification weighting
            if classification in ["auth/session", "privileged"]:
                score += 5
                reasons.append("auth or privileged endpoint")

            elif classification in ["config", "json-api", "graphql", "content-api"]:
                score += 3
                reasons.append("configuration or API endpoint")

            # Status weighting
            if status == 200 and classification not in [
                "unknown",
                "analytics",
                "not-found",
            ]:
                score += 2
                reasons.append("endpoint returned 200")

            elif status in [401, 403]:
                score += 2
                reasons.append("auth-protected endpoint")

            # Parameter weighting
            for param in params:
                kind = param.get("kind")

                if kind == "token_like":
                    score += 5
                    reasons.append("token-like parameter present")

                elif kind == "identifier":
                    score += 3
                    reasons.append("identifier parameter present")

                elif kind == "long_value":
                    score += 2
                    reasons.append("long opaque value present")

            # Signal weighting
            if "json" in signals:
                score += 2
                reasons.append("JSON response detected")

            if "strong_sensitive_words" in signals:
                if classification != "unknown":
                    score += 4
                    reasons.append("strong sensitive words in response")

            if "weak_sensitive_words" in signals:
                # Only boost if combined with something else
                if classification != "unknown":
                    score += 2
                    reasons.append("weak sensitive words + structured endpoint")

            # Finding weighting
            related_findings = [f for f in findings if f.get("url") == url]

            if classification == "unknown" and not related_findings:
                continue

            for finding in related_findings:
                severity = finding.get("severity", "INFO")

                if severity == "HIGH":
                    score += 5
                elif severity == "MEDIUM":
                    score += 3
                elif severity == "LOW":
                    score += 1

                reasons.append("related finding: {}".format(finding.get("type")))

            if score <= 0:
                continue
            if classification == "unknown" and score < 3:
                continue
            if self.is_analytics(url) and score < 10:
                continue

            prioritized.append(
                {
                    "url": url,
                    "classification": classification,
                    "status": status,
                    "score": score,
                    "reasons": sorted(set(reasons)),
                    "params": params,
                    "signals": signals,
                }
            )

        prioritized.sort(key=lambda x: x["score"], reverse=True)
        return prioritized

    def is_static_asset(self, url):
        lower = (url or "").lower()

        static_extensions = [
            ".css",
            ".js",
            ".png",
            ".jpg",
            ".jpeg",
            ".gif",
            ".svg",
            ".webp",
            ".ico",
            ".woff",
            ".woff2",
            ".ttf",
            ".map",
            ".mp4",
            ".webm",
            ".pdf",
        ]

        static_patterns = [
            "/_next/static/",
            "/static/",
            "/assets/",
            "/fonts/",
            "fonts.googleapis.com",
            "fonts.gstatic.com",
        ]

        return any(
            lower.split("?")[0].endswith(ext) for ext in static_extensions
        ) or any(pattern in lower for pattern in static_patterns)

    def is_analytics(self, url: str) -> bool:
        """
        Detect if URL is third-party noise (analytics/tracking/RUM/ads/marketing).
        Delegates to analyzer.noise for a single source of truth.
        """
        return _noise.is_third_party_noise(url)

    def is_translation_api(self, url):
        return "/translations/" in url.lower()

    def is_low_value_config(self, url):
        lower = (url or "").lower()

        return any(
            p in lower
            for p in [
                "/translations/",
                "common.config",
                "common.common",
                "common.uikit",
                "/sdui/",
                "/templates/",
                "/socials",
                "/fss/socials",
                "/css-variables",
            ]
        )

    def is_tracking_url(self, url):
        lower = url.lower()

        return any(
            x in lower
            for x in [
                "cda_id",
                "redirect_data",
                "cda_arg",
                "utm_",
            ]
        )
