import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from output.bounty_report import build_workflow, render_bounty_report_markdown
from output.verification import (
    list_verifications,
    render_verification_markdown,
    save_scan,
    update_verification,
)


class TestVerificationTracking(unittest.TestCase):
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

    def test_update_verification_adds_status_note_and_evidence(self):
        updated = update_verification(
            self.sample_scan(),
            finding="GM-001",
            status="testing",
            note="Baseline captured with my own account.",
            evidence=["evidence/example-baseline.txt"],
        )
        entry = updated["verification"]["GM-001"]
        self.assertEqual(entry["status"], "testing")
        self.assertEqual(len(entry["notes"]), 1)
        self.assertEqual(len(entry["evidence"]), 1)
        self.assertEqual(len(entry["history"]), 1)

    def test_workflow_reflects_confirmed_verification(self):
        updated = update_verification(self.sample_scan(), finding="1", status="confirmed")
        workflow = build_workflow(updated)
        item = workflow["items"][0]
        self.assertEqual(item["verification_status"], "confirmed")
        self.assertEqual(item["status"], "confirmed_manual_verification")
        self.assertEqual(item["confidence"], "HIGH")

    def test_list_and_markdown_render_verification(self):
        updated = update_verification(self.sample_scan(), finding="1", status="not_reportable")
        rows = list_verifications(updated)
        self.assertEqual(rows[0]["verification_status"], "not_reportable")
        md = render_verification_markdown(updated)
        self.assertIn("# GhostMap Verification Tracker", md)
        self.assertIn("not_reportable", md)

    def test_report_draft_includes_verification_status(self):
        updated = update_verification(self.sample_scan(), finding="1", status="confirmed")
        md = render_bounty_report_markdown(updated, finding="GM-001")
        self.assertIn("Verification status: confirmed", md)
        self.assertIn("marks this item as confirmed", md)

    def test_save_scan_writes_json(self):
        updated = update_verification(self.sample_scan(), finding="1", status="testing")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scan.json")
            save_scan(path, updated)
            self.assertTrue(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
