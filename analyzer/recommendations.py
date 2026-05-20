class RecommendationEngine:
    def build(self, prioritized_endpoints, findings):
        recommendations = []

        for endpoint in prioritized_endpoints:
            url = endpoint.get("url", "")
            classification = endpoint.get("classification", "unknown")
            params = endpoint.get("params", [])
            reasons = endpoint.get("reasons", [])

            tests = []

            if classification == "auth/session":
                tests.extend(
                    [
                        "Check whether token/session values are reusable after logout.",
                        "Check whether token/session values expire properly.",
                        "Check whether token/session values are bound to the correct user/session.",
                        "Remove auth-related parameters/headers and compare response behavior.",
                    ]
                )

            elif classification == "content-api":
                tests.extend(
                    [
                        "Check whether public API data exposes private/draft/internal fields.",
                        "Check whether excessive records can be retrieved with limit/order parameters.",
                        "Check whether content types reveal unpublished or sensitive business data.",
                        "Check whether API tokens are public, over-permissive, or reusable across spaces/environments.",
                    ]
                )

            elif classification == "config":
                tests.extend(
                    [
                        "Review config response for exposed API keys, environment names, feature flags, or internal IDs.",
                        "Check whether config values reveal third-party integrations or privileged endpoints.",
                    ]
                )

            elif classification == "graphql":
                tests.extend(
                    [
                        "Check if introspection is enabled.",
                        "Check for unauthenticated queries that expose private data.",
                        "Look for ID-based object access patterns that may lead to IDOR.",
                    ]
                )

            elif classification == "privileged":
                tests.extend(
                    [
                        "Check whether endpoint is properly access controlled.",
                        "Verify unauthenticated and low-privilege users cannot access privileged data.",
                        "Look for debug, admin, internal, or staff-only functionality exposure.",
                    ]
                )

            # Parameter-driven tests
            for param in params:
                name = param.get("name", "")
                kind = param.get("kind", "")

                if kind == "token_like":
                    tests.append(
                        f"Parameter '{name}' looks token-like: test replay, expiry, scope, and user/session binding."
                    )

                elif kind == "identifier":
                    tests.append(
                        f"Parameter '{name}' looks like an identifier: test for IDOR by changing it within authorized scope."
                    )

                elif kind == "long_value":
                    tests.append(
                        f"Parameter '{name}' is a long opaque value: determine whether it is signed, guessable, reusable, or session-bound."
                    )

            # Finding-driven tests
            related_findings = [f for f in findings if f.get("url") == url]

            for finding in related_findings:
                ftype = finding.get("type")

                if ftype == "auth_header_detected":
                    tests.append(
                        "Auth header detected: verify whether the token is public, scoped correctly, and not over-privileged."
                    )

                elif ftype == "sensitive_network_call":
                    tests.append(
                        "Sensitive network call detected: inspect parameters for secrets, tokens, or auth material exposure."
                    )

                elif ftype == "json_response_detected":
                    tests.append(
                        "JSON response detected: review object fields for sensitive or excessive data exposure."
                    )

            if not tests:
                continue

            recommendations.append(
                {
                    "url": url,
                    "classification": classification,
                    "score": endpoint.get("score", 0),
                    "reasons": reasons,
                    "tests": list(dict.fromkeys(tests)),
                }
            )

        return recommendations
