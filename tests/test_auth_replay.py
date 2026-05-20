import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.auth import build_auth_headers, redact_headers
from analyzer.idor_detector import IDORDetector
from analyzer.idor_auto_tester import IDORAutoTester


class TestAuthReplaySupport(unittest.TestCase):
    def test_build_auth_headers(self):
        headers = build_auth_headers(
            cookie="session=abc",
            auth_header="Bearer token",
            extra_headers=["X-Test: yes"],
        )
        self.assertEqual(headers["Cookie"], "session=abc")
        self.assertEqual(headers["Authorization"], "Bearer token")
        self.assertEqual(headers["X-Test"], "yes")

    def test_redact_headers(self):
        safe = redact_headers({"Cookie": "session=abc", "Accept": "application/json"})
        self.assertEqual(safe["Cookie"], "<redacted>")
        self.assertEqual(safe["Accept"], "application/json")

    def test_idor_detector_extracts_json_body_ids(self):
        detector = IDORDetector()
        ids = detector.extract_body_ids('{"userId":"12345","nested":{"listingId":"abc-123"}}')
        names = {i["name"] for i in ids}
        self.assertIn("body:userId", names)
        self.assertIn("body:nested.listingId", names)

    def test_body_identifier_mutation(self):
        tester = IDORAutoTester(replay_original_method=True)
        request_info = {
            "method": "POST",
            "post_data": '{"userId":"12345","nested":{"listingId":"abc-123"}}',
        }
        mutated = tester.mutate_body_identifier(request_info, "body:nested.listingId", "abc-123")
        self.assertIn('"listingId":"abc-1231"', mutated["post_data"])


if __name__ == "__main__":
    unittest.main()
