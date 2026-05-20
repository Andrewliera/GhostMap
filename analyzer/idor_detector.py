import re
import json
from urllib.parse import unquote

from analyzer import noise as _noise


class IDORDetector:
    UUID_PATTERN = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        re.IGNORECASE,
    )

    def run(self, prioritized_endpoints):
        results = []
        seen = set()

        for endpoint in prioritized_endpoints:
            url = endpoint.get("url", "")
            classification = endpoint.get("classification", "unknown")
            params = endpoint.get("params", [])
            request_info = endpoint.get("request") or {}

            if not url:
                continue

            if self.is_low_value_endpoint(url):
                continue

            id_params = [
                p for p in params if self.is_identifier_param(p.get("name", ""))
            ]

            path_ids = self.extract_path_ids(url)
            body_ids = self.extract_body_ids(request_info.get("post_data"))

            for body_id in body_ids:
                id_params.append(body_id)

            for path_id in path_ids:
                id_params.append(
                    {
                        "name": "path_id",
                        "value_preview": path_id,
                        "kind": "path_identifier",
                    }
                )

            if not id_params:
                continue

            severity = self.estimate_severity(url, classification)

            key = (url, tuple(p["value_preview"] for p in id_params))

            if key in seen:
                continue

            seen.add(key)
            results.append(
                {
                    "type": "idor_candidate",
                    "severity": severity,
                    "confidence": "MEDIUM",
                    "url": url,
                    "classification": classification,
                    "params": id_params,
                    "request": request_info,
                    "evidence": self.build_evidence(id_params),
                    "recommended_tests": self.build_tests(id_params),
                }
            )

        return results

    def is_identifier_param(self, name):
        lower = (name or "").lower()

        strong_ids = [
            "user_id",
            "userid",
            "member_id",
            "account_id",
            "customer_id",
            "profile_id",
            "order_id",
            "transaction_id",
            "wallet_id",
        ]

        weak_ids = [
            "id",
            "user",
            "account",
            "profile",
            "order",
        ]

        # ignore known noise params
        ignore = [
            "cda_id",
            "ga_id",
            "device_id",
            "session_id",
            "tracking_id",
        ]

        if lower in ignore:
            return False

        if lower in strong_ids:
            return True

        if any(w == lower for w in weak_ids):
            return True
        # if kind == "identifier":
        # return True
        return False

    def extract_body_ids(self, post_data):
        if not post_data:
            return []
        try:
            data = json.loads(post_data)
        except (TypeError, ValueError, json.JSONDecodeError):
            return []

        candidates = []
        interesting_names = {
            "id", "userid", "user_id", "accountid", "account_id",
            "profileid", "profile_id", "listingid", "listing_id",
            "orderid", "order_id", "transactionid", "transaction_id",
            "brandid", "brand_id", "customerid", "customer_id", "uuid",
        }

        def walk(value, path=""):
            if isinstance(value, dict):
                for key, child in value.items():
                    child_path = f"{path}.{key}" if path else str(key)
                    normalized = str(key).replace("-", "_").lower()
                    compact = normalized.replace("_", "")
                    if compact in interesting_names or normalized in interesting_names:
                        if isinstance(child, (str, int)):
                            preview = str(child)
                            if preview:
                                candidates.append({
                                    "name": f"body:{child_path}",
                                    "value_preview": preview[:120],
                                    "kind": "body_identifier",
                                })
                    walk(child, child_path)
            elif isinstance(value, list):
                for idx, child in enumerate(value):
                    walk(child, f"{path}[{idx}]")

        walk(data)
        seen = set()
        unique = []
        for item in candidates:
            key = (item["name"], item["value_preview"])
            if key not in seen:
                seen.add(key)
                unique.append(item)
        return unique[:6]

    def extract_path_ids(self, url):
        ids = []

        path = unquote((url or "").split("?")[0])

        uuid_matches = self.UUID_PATTERN.findall(path)
        ids.extend(uuid_matches)

        numeric_matches = re.findall(r"/(\d{3,})(?:/|$)", path)
        ids.extend(numeric_matches)

        return list(dict.fromkeys(ids))

    def is_low_value_endpoint(self, url):
        """
        IDOR-specific low-value filter. Delegates the noise classification
        to analyzer.noise (covers RUM/ads/marketing/analytics) and adds
        IDOR-specific exclusions on top (feature flags, release tracks).
        """
        if _noise.is_third_party_noise(url):
            return True

        lower = (url or "").lower()
        idor_specific = [
            "/translations/",
            "/sdui/",
            "/templates/",
            "/socials",
            "/fss/socials",
            "feature_flag",
            "release_track",
        ]
        return any(p in lower for p in idor_specific)

    def estimate_severity(self, url, classification):
        lower = (url or "").lower()

        high_value_words = [
            "user",
            "account",
            "profile",
            "wallet",
            "balance",
            "payment",
            "billing",
            "order",
            "transaction",
            "listing",
            "private",
        ]

        if classification in ["auth/session", "privileged"]:
            return "HIGH"

        if any(w in lower for w in high_value_words):
            return "MEDIUM"

        return "LOW"

    def build_evidence(self, id_params):
        evidence = []

        for param in id_params:
            evidence.append(
                f"Parameter '{param.get('name')}' appears to reference an object or user-controlled identifier."
            )

        return evidence

    def build_tests(self, id_params):
        tests = []

        for param in id_params:
            name = param.get("name")

            if name == "path_id":
                tests.append(
                    "Change the identifier in the URL path and compare response behavior."
                )

                tests.append(
                    "Test the path identifier with another authorized object ID, if available."
                )

                tests.append(
                    "Test the path identifier with a random invalid ID and verify rejection."
                )

                continue

            if str(name).startswith("body:"):
                tests.append(
                    f"Replay the original request and change '{name}' in the JSON body."
                )
                tests.append(
                    f"Change '{name}' to an invalid ID and verify the endpoint rejects it cleanly."
                )
                tests.append(
                    f"Compare '{name}' using a lower-privilege account, if available and in scope."
                )
                continue

            tests.append(
                f"Change '{name}' to another authorized object ID and compare response."
            )

            tests.append(
                f"Change '{name}' to a random invalid ID and verify the endpoint rejects it cleanly."
            )

            tests.append(f"Test '{name}' with a lower-privilege account, if available.")

        return list(dict.fromkeys(tests))
