import re
from urllib.parse import urlparse

from analyzer import noise as _noise


class SecurityAnalyzer:
    def looks_like_secret(self, url):
        lower = (url or "").lower()
        public_key_contexts = [
            "maps.googleapis.com",
            "googleapis.com/maps",
            "google.com/recaptcha",
            "recaptcha",
            "youtube.com",
            "awswaf",
            "edge.sdk.awswaf.com",
        ]
        if any(context in lower for context in public_key_contexts):
            return False
        return bool(
            re.search(
                r"(token|auth|authorization|secret|session|api_key|apikey)=([a-zA-Z0-9\-_\.]{20,})",
                url or "",
                re.IGNORECASE,
            )
        )

    def _is_analytics(self, url: str) -> bool:
        """Check if URL is third-party noise. Delegates to analyzer.noise."""
        return _noise.is_third_party_noise(url)

    def _is_public_api(self, url: str) -> bool:
        """Check if API is likely public (pricing, products, config)."""
        public_patterns = [
            "/pricing",
            "/products",
            "/config",
            "/public/",
            "/catalog",
            "/menu",
            "/translations/",
            "/sdui/",
            "/templates/",
            "/socials",
            "/fss/socials",
            "/css-variables",
        ]
        return any(p in url.lower() for p in public_patterns)

    def _is_sensitive_api(self, url: str) -> bool:
        """Check if API is sensitive (admin, internal, user data)."""
        sensitive_patterns = [
            "/admin",
            "/internal",
            "/user/",
            "/account/",
            "/dashboard",
            "/management",
            "/settings",
        ]
        return any(p in url.lower() for p in sensitive_patterns)

    def analyze(self, pages):
        findings = []

        for page in pages:
            url = self.normalize_url(page["url"])
            #  Case 1: Hidden API behavior
            if page.get("apis") and not page.get("forms"):
                findings.append(
                    {
                        "type": "hidden_api",
                        "url": url,
                        "detail": "API calls found but no visible forms",
                    }
                )

            #  Case 2: Suspicious API endpoints in HTML
            for api in page.get("apis", []):
                if any(x in api.lower() for x in ["admin", "internal", "auth"]):
                    findings.append(
                        {"type": "sensitive_endpoint", "url": url, "endpoint": api}
                    )

            #  Case 3: Forms without method (bad practice)
            for form in page.get("forms", []):
                if form.get("method", "").upper() == "GET":
                    findings.append(
                        {
                            "type": "insecure_form",
                            "url": url,
                            "detail": "Form using GET instead of POST",
                        }
                    )

        return findings

    # NETWORK ANALYSIS
    def analyze_network(self, network):
        findings = []

        for call in network:
            if call.get("type") != "request":
                continue

            method = call.get("method", "")
            url = self.normalize_url(call.get("url", "").lower())

            if self._is_analytics(url):
                continue

            if "/api/" in url or "graphql" in url:
                # determin severity
                if self._is_sensitive_api(url):
                    severity = "HIGH"
                    context = "Public Data Ednpoint"
                elif self._is_public_api(url):
                    severity = "INFO"
                    context = "Public Data Point"
                else:
                    severity = "MEDIUM"
                    context = "Unkown API Endpoint"

                findings.append(
                    {
                        "type": "api_detected",
                        "url": url,
                        "method": method,
                        "severity": severity,
                        "context": context,
                    }
                )

            if self.looks_like_secret(url):
                findings.append(
                    {
                        "type": "sensitive_network_call",
                        "url": url,
                        "method": method,
                        "severity": "HIGH",
                    }
                )

            headers = call.get("headers", {})
            if any(h.lower() == "authorization" for h in headers):
                auth_value = headers.get("authorization", "")

                if self._is_static_token(auth_value):
                    severity = "HIGH"
                    context = "Static authorization token (potential bypass)"

                else:
                    severity = "MEDIUM"
                    context = "Standard Authorization Header"

                findings.append(
                    {
                        "type": "auth_header_detected",
                        "url": url,
                        "header": "authorization",
                        "severity": severity,
                        "context": context,
                    }
                )

        return findings

    def _is_static_token(self, value: str) -> bool:
        """Detect if auth value is static (meaning it would be sus)"""
        if not value:
            return False
        if value.startswith("Bearer ") and "." in value and len(value) < 50:
            return True
        if len(value) < 20:
            return True

        return False

    def deduplicate(self, findings):
        seen = set()
        unique = []

        for f in findings:
            key = (
                f.get("type"),
                f.get("url"),
                f.get("method"),
                f.get("header"),
            )

            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique

    def score(self, findings):
        for f in findings:
            if f["type"] == "sensitive_network_call":
                f["severity"] = "HIGH"
            elif f["type"] == "api_detected":
                if self._is_public_api(f.get("url", "")):
                    f["severity"] = "INFO"
                    f["ignore_in_score"] = True
                else:
                    f["severity"] = f.get("severity", "INFO")
            elif f["type"] == "auth_header_detected":
                f["severity"] = f.get("severity", "MEDIUM")
            elif f["type"] == "insecure_form":
                f["severity"] = "LOW"
            else:
                f["severity"] = "INFO"

        return findings

    def find_entry_points(self, pages):
        entry_points = []

        for page in pages:
            if page.get("forms"):
                entry_points.append({"type": "form_entry", "url": page["url"]})

        #  fallback: root page
        if not entry_points and pages:
            entry_points.append({"type": "root_entry", "url": pages[0]["url"]})

        return entry_points

    def build_attack_paths(self, entry_points, pages, network, findings):
        paths = []

        severity_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

        for entry in entry_points:
            entry_url = self.normalize_url(entry["url"])

            # PART 1: FORM → ACTION
            for page in pages:
                page_url = self.normalize_url(page["url"])

                if page_url == entry_url:
                    for form in page.get("forms", []):
                        action = form.get("action") or entry_url
                        action = self.normalize_url(action or page_url)

                        if self.is_noise(action):
                            continue

                        method = form.get("method", "GET").upper()

                        related_findings = [
                            f
                            for f in findings
                            if self.normalize_url(f.get("url", "")) == action
                        ]

                        # allow same-page forms only if they already have a finding
                        if entry_url == action and not related_findings:
                            continue

                        severity = max(
                            [f.get("severity", "INFO") for f in related_findings],
                            key=lambda s: severity_order.get(s, 0),
                            default="LOW" if method == "GET" else "INFO",
                        )
                        if severity == "INFO":
                            continue
                        paths.append(
                            {
                                "entry": entry_url,
                                "target": action,
                                "method": method,
                                "findings": related_findings,
                                "severity": severity,
                            }
                        )

            # PART 2: ENTRY → NETWORK
            for call in network:
                if call.get("type") != "request":
                    continue

                target_url = self.normalize_url(call.get("url", ""))
                target_key_url = self.normalize_for_chain(target_url)

                if self.is_low_value_attack_target(target_key_url):
                    continue

                if any(
                    x in target_url.lower()
                    for x in [
                        "feature_flag",
                        "release_track",
                        "tracking",
                        "analytics",
                        "maps.googleapis",
                        "recaptcha",
                    ]
                ):
                    continue

                if "/translations/" in target_url:
                    continue

                if self.is_noise(target_url):
                    continue

                if entry_url == target_url:
                    continue

                if not self.same_domain(entry_url, target_url):
                    continue

                method = call.get("method", "")

                related_findings = [
                    f
                    for f in findings
                    if self.normalize_url(f.get("url", "")) == target_url
                ]

                severity = max(
                    [f.get("severity", "INFO") for f in related_findings],
                    key=lambda s: severity_order.get(s, 0),
                    default="INFO",
                )
                if severity == "INFO":
                    continue
                if "tracker" in target_url.lower():
                    continue
                paths.append(
                    {
                        "entry": entry_url,
                        "target": target_key_url,
                        "method": method,
                        "findings": related_findings,
                        "severity": severity,
                    }
                )

        # Deduplicate
        seen = set()
        unique_paths = []

        for p in paths:
            key = (p["entry"], p["target"], p["method"])
            if key not in seen:
                seen.add(key)
                unique_paths.append(p)

        return unique_paths[:10]

    def is_noise(self, url):
        noise_extensions = [
            ".css",
            ".js",
            ".png",
            ".jpg",
            ".jpeg",
            ".gif",
            ".svg",
            ".woff",
            ".woff2",
            ".ttf",
            ".txt",
        ]

        noise_fragments = [
            "_rsc=",
            "/_next/",
        ]

        return any(url.endswith(ext) for ext in noise_extensions) or any(
            fragment in url for fragment in noise_fragments
        )

    def normalize_url(self, url):
        return url.split("#")[0].rstrip("/")

    def same_domain(self, url1, url2):
        def normalize(netloc):
            return netloc.replace("www.", "")

        return normalize(urlparse(url1).netloc) == normalize(urlparse(url2).netloc)

    def build_multi_step_paths(self, entry_points, network, findings):
        paths = []
        adjacency = {}
        risk_urls = {}

        # Map risky URLs from findings
        for f in findings:
            url = self.normalize_for_chain(f.get("url", ""))
            severity = f.get("severity", "INFO")

            if severity == "INFO":
                continue

            risk_urls[url] = severity

        # Build clean adjacency map
        for call in network:
            if call.get("type") != "request":
                continue

            target = self.normalize_url(call.get("url", ""))

            if not target:
                continue

            if self.is_noise(target) or self._is_analytics(target):
                continue

            if "maps.googleapis.com" in target.lower():
                continue

            if "/translations/" in target.lower():
                continue

            if "/tracker" in target.lower():
                continue

            referer = self.normalize_url(call.get("headers", {}).get("referer", ""))

            if not referer:
                continue

            if not self.same_domain(referer, target):
                continue

            normalized_referer = self.normalize_for_chain(referer)
            normalized_target = self.normalize_for_chain(target)

            adjacency.setdefault(normalized_referer, set()).add(normalized_target)

        def dfs(current, path, visited, depth=0):
            if depth > 2:
                return

            visited.add(current)
            path.append(current)

            if current in risk_urls and len(path) > 1:
                paths.append(
                    {
                        "chain": path.copy(),
                        "severity": risk_urls[current],
                    }
                )

            for neighbor in adjacency.get(current, []):
                if neighbor in visited:
                    continue

                dfs(neighbor, path, visited, depth + 1)

            path.pop()
            visited.remove(current)

        for entry in entry_points:
            start = self.normalize_for_chain(entry.get("url", ""))
            dfs(start, [], set())

        # Deduplicate
        seen = set()
        unique = []

        for p in paths:
            key = tuple(p.get("chain", []))

            if key in seen:
                continue

            seen.add(key)
            unique.append(p)

        # Sort by severity
        severity_rank = {
            "HIGH": 3,
            "MEDIUM": 2,
            "LOW": 1,
            "INFO": 0,
        }

        unique.sort(
            key=lambda p: severity_rank.get(p.get("severity", "INFO"), 0),
            reverse=True,
        )

        return unique[:15]

    def path_only(self, url):
        return urlparse(url).path.rstrip("/")

    def likely_related(self, source_url, target_url):
        source_path = self.path_only(source_url)
        target_path = self.path_only(target_url)

        if not source_path or not target_path:
            return False

        source_last = source_path.split("/")[-1]
        target_last = target_path.split("/")[-1]

        return (
            source_path == target_path
            or source_last == target_last
            or source_last in target_path
            or target_last in source_path
        )

    def correlate_forms_to_apis(self, pages, network, findings):
        correlations = []
        seen_forms = set()

        severity_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

        for page in pages:
            page_url = self.normalize_url(page["url"])

            for form in page.get("forms", []):
                action = self.normalize_url(form.get("action") or page_url)
                method = form.get("method", "GET").upper()

                form_key = (page_url, action, method)
                if form_key in seen_forms:
                    continue
                seen_forms.add(form_key)

                matches = []

                for call in network:
                    if call.get("type") != "request":
                        continue

                    target_url = self.normalize_url(call.get("url", ""))

                    if self.is_noise(target_url):
                        continue

                    if not self.same_domain(action, target_url):
                        continue

                    if self.likely_related(action, target_url):
                        related_findings = [
                            f
                            for f in findings
                            if self.normalize_url(f.get("url", "")) == target_url
                        ]

                        # Safe severity calculation with empty list handling
                        if related_findings:
                            severity = max(
                                [f.get("severity", "INFO") for f in related_findings],
                                key=lambda s: severity_order.get(s, 0),
                                default="INFO",
                            )
                        else:
                            severity = "INFO"

                        confidence = self.correlation_confidence(action, target_url)
                        matches.append(
                            {
                                "target": target_url,
                                "method": call.get("method", method),
                                "severity": severity,
                                "confidence": confidence,
                                "findings": related_findings,
                            }
                        )

                seen = set()
                unique_matches = []
                for m in matches:
                    key = (m["target"], m["method"])
                    if key not in seen:
                        seen.add(key)
                        unique_matches.append(m)

                correlations.append(
                    {
                        "page": page_url,
                        "form_action": action,
                        "form_method": method,
                        "matches": unique_matches,
                    }
                )

        return correlations

    def correlation_confidence(self, form_action, target_url):
        form_path = self.path_only(form_action)
        target_path = self.path_only(target_url)

        if not form_path or not target_path:
            return "LOW"

        if self.normalize_url(form_action) == self.normalize_url(target_url):
            return "HIGH"

        if form_path == target_path:
            return "HIGH"

        form_last = form_path.split("/")[-1]
        target_last = target_path.split("/")[-1]

        if form_last == target_last:
            return "HIGH"

        if form_last in target_path or target_last in form_path:
            return "MEDIUM"

        return "LOW"

    def build_attack_surface(self, findings, paths):
        finding_score_map = {"HIGH": 5, "MEDIUM": 3, "LOW": 1, "INFO": 0}
        path_score_map = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        recon_only = {
            "api_detected",
            "json_response_detected",
            "hidden_api",
            "weak_sensitive_response_content",
            "weak_sensitivity_response_content",
        }

        surface = {}

        for f in findings:
            url = self.normalize_url(f.get("url", ""))
            if not url or self._is_analytics(url) or self.is_low_value_attack_target(url):
                continue
            if f.get("ignore_in_score") or f.get("type") in recon_only:
                continue
            severity = f.get("severity", "INFO")
            amount = finding_score_map.get(severity, 0)
            if amount <= 0:
                continue
            surface.setdefault(url, 0)
            surface[url] += amount

        for p in paths:
            url = self.normalize_url(p.get("target", ""))
            if not url or self._is_analytics(url) or self.is_low_value_attack_target(url):
                continue
            severity = p.get("severity", "INFO")
            amount = path_score_map.get(severity, 0)
            if amount <= 0:
                continue
            surface.setdefault(url, 0)
            surface[url] += amount

        return sorted(surface.items(), key=lambda x: x[1], reverse=True)

    def build_risk_summary(
        self, findings, paths, multi_paths, discoveries, prioritized_endpoints
    ):
        score = 0
        seen_urls = set()

        severity_score = {"HIGH": 5, "MEDIUM": 3, "LOW": 1, "INFO": 0}

        def add_score(url, amount):
            normalized = self.normalize_url(url or "")

            if not normalized:
                return 0

            if normalized not in seen_urls:
                seen_urls.add(normalized)
                return amount

            return max(1, amount // 2) if amount > 0 else 0

        for f in findings:
            if f.get("ignore_in_score"):
                continue

            f_type = f.get("type")

            if f_type in [
                "api_detected",
                "json_response_detected",
                "hidden_api",
                "weak_sensitive_response_content",
                "weak_sensitivity_response_content",
            ]:
                continue

            url = f.get("url", "")
            if self._is_analytics(url) or self.is_low_value_attack_target(url):
                continue

            amount = severity_score.get(f.get("severity", "INFO"), 0)
            score += add_score(url, amount)

        for p in paths:
            target = p.get("target", "")
            if self._is_analytics(target) or self.is_low_value_attack_target(target):
                continue
            amount = severity_score.get(p.get("severity", "INFO"), 0)
            score += add_score(target, amount)

        for p in multi_paths:
            amount = severity_score.get(p.get("severity", "INFO"), 0)

            chain = p.get("chain", [])
            target = chain[-1] if chain else ""

            score += add_score(target, amount)

        for d in discoveries:
            if d.get("confidence") in ["CONFIRMED", "HIGH"]:
                score += add_score(d.get("url", ""), 2)

        for e in prioritized_endpoints:
            url = e.get("url", "")
            if self._is_analytics(url) or self.is_low_value_attack_target(url):
                continue
            reasons = e.get("reasons", [])
            has_behavior = any(
                "auth" in r or "sensitive" in r or "identifier" in r or "token" in r
                for r in reasons
            )
            amount = min(e.get("score", 0), 5 if has_behavior else 2)
            score += add_score(url, amount)

        if score >= 25:
            grade = "HIGH"
        elif score >= 8:
            grade = "MEDIUM"
        elif score >= 1:
            grade = "LOW"
        else:
            grade = "INFO"

        return {
            "score": score,
            "grade": grade,
            "finding_count": len(findings),
            "attack_path_count": len(paths),
            "multi_step_chain_count": len(multi_paths),
            "discovery_count": len(discoveries),
            "priority_endpoint_count": len(prioritized_endpoints),
        }

    def normalize_for_chain(self, url):
        url = self.normalize_url(url or "")

        # Collapse UUIDs
        url = re.sub(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "{uuid}",
            url,
            flags=re.IGNORECASE,
        )

        # Collapse long numeric IDs
        url = re.sub(r"/\d{3,}(?=/|$)", "/{id}", url)

        return url

    def is_low_value_attack_target(self, url):
        lower = (url or "").lower()

        low_value = [
            "feature_flag",
            "release_track",
            "tracking",
            "analytics",
            "maps.googleapis",
            "recaptcha",
            "youtube.com/youtubei",
            "google.com/recaptcha",
            "awswaf",
            "/translations/",
            "/static/",
            ".js",
            ".css",
            ".png",
            ".jpg",
            ".svg",
        ]

        return any(x in lower for x in low_value)
