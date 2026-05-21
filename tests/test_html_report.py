"""
Smoke tests for the HTML report renderer.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from output.html_report import render


class TestHtmlReportRender(unittest.TestCase):

    def test_empty_scan_renders(self):
        """Renderer must not crash on an empty/permissive scan."""
        html = render({})
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("</html>", html)
        self.assertIn("GhostMap", html)

    def test_minimal_scan_renders(self):
        scan = {
            "scope": {"program": "permissive", "platform": "—", "permissive": True},
            "pages": [{"url": "https://example.com"}],
            "risk_summary": {
                "grade": "INFO", "score": 0, "finding_count": 0,
                "attack_path_count": 0, "multi_step_chain_count": 0,
                "discovery_count": 0, "priority_endpoint_count": 0,
            },
        }
        html = render(scan)
        self.assertIn("https://example.com", html)
        self.assertIn("INFO", html)

    def test_scan_with_idor_candidate(self):
        scan = {
            "scope": {"program": "twilio", "permissive": True},
            "pages": [{"url": "https://twilio.com/blog"}],
            "risk_summary": {"grade": "MEDIUM", "score": 36, "finding_count": 9,
                             "priority_endpoint_count": 6},
            "idor_results": [{
                "url": "https://www.twilio.com/en-us/traits/anonymous/abc-123",
                "severity": "LOW", "confidence": "MEDIUM", "type": "idor_candidate",
                "params": [{"name": "path_id", "kind": "path_identifier",
                            "value_preview": "abc-123"}],
                "evidence": ["Parameter 'path_id' references an identifier."],
                "recommended_tests": ["Change the identifier and compare."],
            }],
            "idor_auto_tests": [{
                "url": "https://www.twilio.com/en-us/traits/anonymous/abc-123",
                "verdict": {"verdict": "identifier_appears_validated",
                            "confidence": "MEDIUM", "reason": "Status changed."},
                "checks": [{"test": "idor_param_mutation", "param": "path_id",
                            "result": "status_changed",
                            "meaning": "Endpoint may validate access.",
                            "observed": {"status": 404, "length": 142}}],
            }],
        }
        html = render(scan)
        self.assertIn("path_id", html)
        self.assertIn("identifier_appears_validated", html)
        self.assertIn("idor_param_mutation", html)

    def test_scoped_scan_with_skipped_urls(self):
        scan = {
            "scope": {
                "program": "meesho", "platform": "hackerone", "permissive": False,
                "loaded_from": "scopes/example.yaml",
                "skipped_out_of_scope": [
                    {"url": "https://m.evil.com", "reason": "host not in scope"},
                    {"url": "https://www.meesho.com/admin",
                     "reason": "path matches out-of-scope pattern '^/admin'"},
                ],
            },
            "pages": [{"url": "https://www.meesho.com"}],
            "risk_summary": {"grade": "LOW", "score": 5},
        }
        html = render(scan)
        self.assertIn("meesho", html)
        self.assertIn("hackerone", html)
        self.assertIn("2 URLs skipped", html)

    def test_idor_skipped_renders_correctly(self):
        scan = {
            "scope": {"program": "meesho"},
            "pages": [{"url": "https://www.meesho.com"}],
            "idor_results": [{
                "url": "https://www.meesho.com/api/orders/123",
                "severity": "LOW", "confidence": "MEDIUM",
                "type": "idor_candidate", "params": [],
            }],
            "idor_auto_tests": [{
                "url": "https://www.meesho.com/api/orders/123",
                "skipped": True,
                "reason": "active IDOR testing not permitted under scope 'meesho'",
            }],
        }
        html = render(scan)
        self.assertIn("SKIPPED", html)
        self.assertIn("not permitted under scope", html)

    def test_html_escapes_user_content(self):
        """URLs and finding types containing HTML chars must be escaped."""
        scan = {
            "scope": {"program": "test"},
            "pages": [{"url": "https://example.com/?q=<script>alert(1)</script>"}],
            "findings": [{
                "severity": "LOW", "type": "<img src=x>",
                "url": "https://example.com/'>injection",
            }],
        }
        html = render(scan)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<img src=x>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_findings_sorted_by_severity(self):
        scan = {
            "scope": {"program": "x"},
            "pages": [{"url": "https://example.com"}],
            "findings": [
                {"severity": "INFO", "type": "info_a", "url": "https://example.com/a"},
                {"severity": "HIGH", "type": "high_b", "url": "https://example.com/b"},
                {"severity": "LOW",  "type": "low_c",  "url": "https://example.com/c"},
            ],
        }
        html = render(scan)
        idx_high = html.find("high_b")
        idx_low = html.find("low_c")
        idx_info = html.find("info_a")
        self.assertGreater(idx_high, 0)
        self.assertLess(idx_high, idx_low)
        self.assertLess(idx_low, idx_info)

    def test_exploit_view_renders_reportability(self):
        scan = {
            "scope": {"program": "x"},
            "pages": [{"url": "https://example.com"}],
            "exploit_view": [{
                "severity": "MEDIUM",
                "score": 12,
                "confidence": "LOW",
                "reportability": "needs_authenticated_testing",
                "entry": "https://example.com",
                "method": "POST",
                "target": "https://example.com/api/user/{id}",
                "evidence": ["Observed HTTP 401 response"],
                "reasons": ["auth-protected endpoint; needs authenticated testing"],
            }],
        }
        html = render(scan)
        self.assertIn("Exploit View", html)
        self.assertIn("needs_authenticated_testing", html)
        self.assertIn("Observed HTTP 401 response", html)


if __name__ == "__main__":
    unittest.main()
