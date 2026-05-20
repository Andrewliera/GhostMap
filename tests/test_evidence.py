import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from output.bounty_report import build_workflow, render_bounty_report_markdown
from output.evidence import add_evidence_bundle, render_evidence_markdown, sanitize_evidence_text
from output.html_report import render as render_html_report


class TestEvidenceCapture(unittest.TestCase):
    def sample_scan(self):
        return {
            "scope": {"program": "demo", "platform": "hackerone"},
            "pages": [{"url": "https://example.com"}],
            "risk_summary": {"grade": "MEDIUM", "score": 12, "finding_count": 3},
            "exploit_view": [
                {
                    "severity": "MEDIUM",
                    "score": 13,
                    "confidence": "LOW",
                    "reportability": "needs_authenticated_testing",
                    "entry": "https://example.com",
                    "method": "GET",
                    "target": "https://example.com/api/users/{id}",
                    "evidence": ["Observed HTTP 401 response"],
                    "reasons": ["auth-protected endpoint; needs authenticated testing"],
                }
            ],
        }

    def test_sanitize_evidence_redacts_headers_and_fields(self):
        raw = (
            "GET /api/users?token=abc123secret HTTP/1.1\n"
            "Authorization: Bearer abcdefghijklmnop\n"
            "Cookie: session=supersecret\n"
            '{"password":"hunter2","api_key":"abc123"}'
        )
        sanitized = sanitize_evidence_text(raw)
        preview = sanitized["sanitized_preview"]
        self.assertIn("Authorization: <redacted>", preview)
        self.assertIn("Cookie: <redacted>", preview)
        self.assertIn("token=<redacted>", preview)
        self.assertNotIn("hunter2", preview)
        self.assertNotIn("supersecret", preview)

    def test_add_evidence_bundle_persists_sanitized_request_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = os.path.join(tmp, "request.txt")
            res = os.path.join(tmp, "response.txt")
            with open(req, "w", encoding="utf-8") as f:
                f.write("GET /api/users HTTP/1.1\nAuthorization: Bearer abcdefghijklmnop\n")
            with open(res, "w", encoding="utf-8") as f:
                f.write('{"id":1,"token":"secret-token-value"}')

            updated = add_evidence_bundle(
                self.sample_scan(),
                finding="GM-001",
                request_path=req,
                response_path=res,
                note="Captured with owned account only.",
                label="baseline request/response",
            )

        entry = updated["verification"]["GM-001"]
        self.assertEqual(len(entry["evidence_bundles"]), 1)
        bundle = entry["evidence_bundles"][0]
        self.assertEqual(bundle["label"], "baseline request/response")
        self.assertIn("<redacted>", bundle["request"]["sanitized_preview"])
        self.assertIn("<redacted>", bundle["response"]["sanitized_preview"])

    def test_workflow_report_and_html_include_evidence_bundles(self):
        updated = add_evidence_bundle(
            self.sample_scan(),
            finding="1",
            note="Sanitized proof only.",
            label="manual baseline",
        )
        workflow = build_workflow(updated)
        self.assertEqual(len(workflow["items"][0]["evidence_bundles"]), 1)

        md = render_bounty_report_markdown(updated, finding="GM-001")
        self.assertIn("Attached Sanitized Evidence", md)
        self.assertIn("manual baseline", md)

        evidence_md = render_evidence_markdown(updated, finding="GM-001")
        self.assertIn("# GhostMap Evidence", evidence_md)
        self.assertIn("manual baseline", evidence_md)

        html = render_html_report(updated)
        self.assertIn("attached evidence bundles", html)
        self.assertIn("manual baseline", html)


if __name__ == "__main__":
    unittest.main()
