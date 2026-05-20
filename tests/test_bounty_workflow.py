import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from output.bounty_report import (
    build_workflow,
    render_workflow_markdown,
    render_bounty_report_markdown,
    resolve_workflow_item,
)


class TestBountyWorkflow(unittest.TestCase):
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
                    "method": "POST",
                    "target": "https://example.com/api/users/{id}",
                    "evidence": ["Observed HTTP 401 response"],
                    "reasons": ["auth-protected endpoint; needs authenticated testing"],
                }
            ],
            "idor_results": [
                {
                    "url": "https://example.com/api/orders/12345",
                    "severity": "LOW",
                    "confidence": "MEDIUM",
                    "type": "idor_candidate",
                    "evidence": ["Identifier-like path segment detected"],
                    "recommended_tests": ["Change the identifier and compare response behavior."],
                }
            ],
        }

    def test_build_workflow_prioritizes_items(self):
        workflow = build_workflow(self.sample_scan())
        self.assertGreaterEqual(len(workflow["items"]), 2)
        self.assertEqual(workflow["items"][0]["id"], "GM-001")
        self.assertIn("target", workflow["items"][0])
        self.assertIn("next_actions", workflow)

    def test_workflow_markdown_renders_table(self):
        md = render_workflow_markdown(self.sample_scan())
        self.assertIn("# GhostMap Bug Bounty Workflow", md)
        self.assertIn("| ID | Severity | Status | Confidence | Target |", md)
        self.assertIn("GM-001", md)
        self.assertIn("Verification Checklist", md)

    def test_bounty_report_draft_is_conservative(self):
        md = render_bounty_report_markdown(self.sample_scan(), finding="1")
        self.assertIn("# Potential broken object-level authorization candidate", md)
        self.assertIn("## Safe Verification Steps", md)
        self.assertIn("should only be submitted after", md)
        self.assertIn("Do not include private user data", md)

    def test_resolve_by_id(self):
        workflow = build_workflow(self.sample_scan())
        item = resolve_workflow_item(workflow, "GM-001")
        assert item is not None
        self.assertEqual(item["id"], "GM-001")


if __name__ == "__main__":
    unittest.main()
