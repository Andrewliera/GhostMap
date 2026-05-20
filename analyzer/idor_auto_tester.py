import hashlib
import json
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.scope import Scope


class IDORAutoTester:
    def __init__(self, timeout=5, scope=None, auth_headers=None, replay_original_method=False):
        self.timeout = timeout
        self.scope = scope or Scope.permissive()
        self.auth_headers = auth_headers or {}
        self.replay_original_method = replay_original_method

    def run(self, idor_candidates, max_tests=3):
        # Hard gate: if the program forbids active IDOR mutation, we don't
        # touch anything. Caller can still surface the candidates themselves
        # via the IDORDetector for manual review.
        if not self.scope.permits("active_idor_testing"):
            return [
                {
                    "url": c.get("url"),
                    "skipped": True,
                    "reason": (
                        f"active IDOR testing not permitted under "
                        f"scope {self.scope.program!r}"
                    ),
                }
                for c in idor_candidates
            ]

        results = []
        seen = set()

        for candidate in idor_candidates:
            url = candidate.get("url", "")
            params = candidate.get("params", [])
            request_info = candidate.get("request") or {}

            if not url or not params:
                continue

            # Per-URL scope check too — even with permission granted,
            # only mutate identifiers on in-scope assets.
            if not self.scope.is_in_scope(url):
                results.append(
                    {
                        "url": url,
                        "skipped": True,
                        "reason": self.scope.reason_blocked(url),
                    }
                )
                continue

            checks = []

            for param in params[:2]:
                name = param.get("name")
                value = param.get("value_preview", "")
                kind = param.get("kind", "")

                if not name:
                    continue

                key = (url, name, value)

                if key in seen:
                    continue

                seen.add(key)

                if kind == "body_identifier" and not self.replay_original_method:
                    checks.append(
                        {
                            "test": "idor_body_param_mutation",
                            "param": name,
                            "original_value": value,
                            "result": "skipped_requires_replay",
                            "meaning": "Body identifier testing requires --replay-original-method.",
                            "baseline": {},
                            "observed": {},
                        }
                    )
                    continue

                baseline = self.fetch(url, request_info=request_info)

                if not baseline or baseline.get("error"):
                    checks.append(
                        {
                            "test": "idor_baseline_fetch",
                            "param": name,
                            "original_value": value,
                            "result": "request_error",
                            "meaning": "Baseline request failed; manual replay required.",
                            "baseline": baseline or {},
                            "observed": {},
                        }
                    )
                    continue

                mutated_request = request_info
                if name == "path_id":
                    mutated_url = self.mutate_path_identifier(url, value)
                elif kind == "body_identifier":
                    mutated_url = url
                    mutated_request = self.mutate_body_identifier(request_info, name, value)
                else:
                    mutated_url = self.mutate_identifier(url, name, value)

                observed = self.fetch(mutated_url, request_info=mutated_request)

                if not observed or observed.get("error"):
                    checks.append(
                        {
                            "test": "idor_param_mutation",
                            "param": name,
                            "original_value": value,
                            "mutated_url": mutated_url,
                            "result": "request_error",
                            "meaning": "Mutated request failed; manual replay required.",
                            "baseline": baseline,
                            "observed": observed or {},
                        }
                    )
                    continue

                # Ignore blocked / unsupported-method responses
                if observed.get("status") in [401, 403, 405]:
                    checks.append(
                        {
                            "test": "idor_param_mutation",
                            "param": name,
                            "original_value": value,
                            "mutated_url": mutated_url,
                            "result": "blocked_or_unsupported",
                            "meaning": "Mutated request returned auth/unsupported-method status.",
                            "baseline": baseline,
                            "observed": observed,
                        }
                    )
                    continue

                result = self.compare(baseline, observed)

                checks.append(
                    {
                        "test": "idor_body_param_mutation" if kind == "body_identifier" else "idor_param_mutation",
                        "param": name,
                        "original_value": value,
                        "mutated_url": mutated_url,
                        "result": result,
                        "meaning": self.interpret(result, observed),
                        "baseline": baseline,
                        "observed": observed,
                    }
                )

            if checks:
                results.append(
                    {
                        "type": "idor_auto_test",
                        "url": url,
                        "classification": candidate.get("classification", "unknown"),
                        "checks": checks,
                        "verdict": self.build_verdict(checks),
                    }
                )

            if len(results) >= max_tests:
                break

        return results

    def fetch(self, url, request_info=None):
        request_info = request_info or {}
        method = "GET"
        data = None
        headers = {
            "User-Agent": "GhostMap-IDORAutoTester/0.2",
        }
        headers.update(self.auth_headers)

        if self.replay_original_method and request_info:
            method = (request_info.get("method") or "GET").upper()
            data = request_info.get("post_data")
            for name, value in (request_info.get("headers") or {}).items():
                lname = name.lower()
                if lname in {"authorization", "cookie", "set-cookie"}:
                    continue
                if lname in {"host", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}:
                    continue
                headers.setdefault(name, value)

        try:
            response = requests.request(
                method,
                url,
                data=data,
                timeout=self.timeout,
                allow_redirects=True,
                headers=headers,
            )

            body = response.text or ""

            return {
                "status": response.status_code,
                "length": len(body),
                "hash": self.hash_body(body),
                "content_type": response.headers.get("content-type", ""),
                "preview": body[:300],
                "method": method,
            }

        except Exception as e:
            return {
                "error": str(e),
                "method": method,
            }

    def mutate_identifier(self, url, param_name, original_value):
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)

        mutated = self.safe_mutation(original_value)

        if param_name in qs:
            qs[param_name] = [mutated]

        new_query = urlencode(qs, doseq=True)

        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    def mutate_path_identifier(self, url, original_value):
        original_value = str(original_value or "")

        if not original_value:
            return url

        mutated = self.safe_mutation(original_value)

        return url.replace(original_value, mutated, 1)

    def mutate_body_identifier(self, request_info, param_name, original_value):
        mutated = dict(request_info or {})
        body = mutated.get("post_data")
        if not body:
            return mutated

        try:
            parsed = json.loads(body)
        except (TypeError, ValueError, json.JSONDecodeError):
            return mutated

        target_path = param_name.replace("body:", "", 1)
        replacement = self.safe_mutation(original_value)

        def set_by_path(obj, dotted):
            parts = dotted.split(".")
            cur = obj
            for part in parts[:-1]:
                if "[" in part and part.endswith("]"):
                    key, idx = part[:-1].split("[", 1)
                    cur = cur[key][int(idx)]
                else:
                    cur = cur[part]
            last = parts[-1]
            if "[" in last and last.endswith("]"):
                key, idx = last[:-1].split("[", 1)
                cur[key][int(idx)] = replacement
            else:
                cur[last] = replacement

        try:
            set_by_path(parsed, target_path)
            mutated["post_data"] = json.dumps(parsed, separators=(",", ":"))
        except Exception:
            return mutated

        return mutated

    def safe_mutation(self, value):
        value = str(value or "")

        if value.isdigit():
            number = int(value)
            return str(number + 1)

        if len(value) >= 8:
            return value[:-1] + ("0" if value[-1] != "0" else "1")

        return value + "1"

    def compare(self, baseline, observed):
        if not observed:
            return "no_response"

        if observed.get("error"):
            return "request_error"

        if baseline.get("status") != observed.get("status"):
            return "status_changed"

        if baseline.get("hash") != observed.get("hash"):
            return "content_changed"

        return "same_response"

    def interpret(self, result, observed):
        status = observed.get("status")

        if result == "same_response":
            if status == 200:
                return (
                    "Mutated identifier returned the same valid response. "
                    "This may mean the identifier is ignored, or access control is weak. Manual review required."
                )

            return (
                "Mutated identifier returned the same response, but the status was not 200. "
                "This is likely low-value unless manual review shows otherwise."
            )

        if result == "content_changed":
            return (
                "Mutated identifier changed response content. "
                "Manually inspect whether another object or user-owned resource was returned."
            )

        if result == "status_changed":
            return (
                "Mutated identifier changed status. "
                "Endpoint may validate object access or reject invalid identifiers."
            )

        if result == "request_error":
            return "Request failed during test."

        if result == "no_response":
            return "No response was received during test."

        if result == "blocked_or_unsupported":
            return "The endpoint blocked the mutation or did not support this replay method."

        return "Manual review required."

    def build_verdict(self, checks):
        results = [c.get("result") for c in checks]
        statuses = [
            c.get("observed", {}).get("status")
            for c in checks
            if c.get("observed", {}).get("status") is not None
        ]

        if "content_changed" in results:
            return {
                "verdict": "possible_idor_behavior",
                "confidence": "LOW",
                "reason": "Changing an identifier changed response content. Manual review required.",
            }

        if "same_response" in results and any(status == 200 for status in statuses):
            return {
                "verdict": "possible_unvalidated_identifier",
                "confidence": "LOW",
                "reason": "Mutated identifier returned a same/similar HTTP 200 response.",
            }

        if "status_changed" in results:
            return {
                "verdict": "identifier_appears_validated",
                "confidence": "MEDIUM",
                "reason": "Changing identifier altered HTTP status.",
            }

        if "skipped_requires_replay" in results:
            return {
                "verdict": "replay_required",
                "confidence": "INFO",
                "reason": "At least one body identifier needs --replay-original-method for safe testing.",
            }

        return {
            "verdict": "inconclusive",
            "confidence": "LOW",
            "reason": "No clear access-control signal.",
        }

    def hash_body(self, body):
        return hashlib.sha256((body or "").encode("utf-8", errors="ignore")).hexdigest()
