import hashlib
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class AutoTester:
    def __init__(self, timeout=5):
        self.timeout = timeout

    def run(self, prioritized_endpoints, max_endpoints=3, max_params=2):
        results = []

        for endpoint in prioritized_endpoints[:max_endpoints]:
            url = endpoint.get("url", "")
            params = endpoint.get("params", [])
            classification = endpoint.get("classification", "unknown")

            if not url:
                continue

            token_params = [
                p for p in params if p.get("kind") in ["token_like", "long_value"]
            ]

            token_params = token_params[:max_params]

            if not token_params:
                continue

            baseline = self.fetch(url)

            if not baseline:
                continue

            checks = []

            checks.append(self.replay_check(url, baseline))

            for param in token_params:
                name = param.get("name")

                if not name:
                    continue

                checks.append(self.remove_param_check(url, name, baseline))
                checks.append(self.mutate_param_check(url, name, baseline))

            results.append(
                {
                    "url": url,
                    "classification": classification,
                    "checks": checks,
                }
            )

        return results

    def fetch(self, url):
        try:
            response = requests.get(
                url,
                timeout=self.timeout,
                allow_redirects=True,
                headers={"User-Agent": "GhostMap-AutoTester/0.1"},
            )

            body = response.text or ""

            return {
                "status": response.status_code,
                "length": len(body),
                "hash": self.hash_body(body),
                "content_type": response.headers.get("content-type", ""),
            }

        except Exception as e:
            return {
                "error": str(e),
            }

    def replay_check(self, url, baseline):
        replay = self.fetch(url)

        result = self.compare(baseline, replay)

        return {
            "test": "replay_request",
            "description": "Replay the original request and compare response stability.",
            "result": result,
            "meaning": self.interpret("replay_request", result),
            "baseline": baseline,
            "observed": replay,
        }

    def remove_param_check(self, url, param_name, baseline):
        modified_url = self.remove_param(url, param_name)
        observed = self.fetch(modified_url)
        result = self.compare(baseline, observed)

        return {
            "test": "remove_param",
            "param": param_name,
            "description": "Remove token-like/opaque parameter and compare response behavior.",
            "modified_url": modified_url,
            "result": result,
            "meaning": self.interpret("remove_param", result),
            "baseline": baseline,
            "observed": observed,
        }

    def mutate_param_check(self, url, param_name, baseline):
        modified_url = self.mutate_param(url, param_name)
        observed = self.fetch(modified_url)

        result = self.compare(baseline, observed)

        return {
            "test": "mutate_param",
            "param": param_name,
            "description": "Slightly mutate token-like/opaque parameter and compare response behavior.",
            "modified_url": modified_url,
            "result": result,
            "meaning": self.interpret("mutate_param", result),
            "baseline": baseline,
            "observed": observed,
        }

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

    def remove_param(self, url, param_name):
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)

        qs.pop(param_name, None)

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

    def mutate_param(self, url, param_name):
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)

        if param_name in qs and qs[param_name]:
            original = qs[param_name][0]

            if len(original) > 4:
                mutated = original[:-1] + ("x" if original[-1] != "x" else "y")
            else:
                mutated = original + "x"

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

    def hash_body(self, body):
        return hashlib.sha256((body or "").encode("utf-8", errors="ignore")).hexdigest()

    def interpret(self, test, result):
        if test == "replay_request" and result in ["same_response", "content_changed"]:
            return "Original request is replayable enough to return a response."

        if test in ["remove_param", "mutate_param"] and result == "status_changed":
            return "Parameter appears security-relevant; changing/removing it alters access behavior."

        if test in ["remove_param", "mutate_param"] and result == "same_response":
            return "Parameter may not be required; verify manually."

        return "Review manually."
