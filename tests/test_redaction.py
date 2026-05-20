"""
Tests for core.auth redaction.

The crawler captures request and response data into the scan JSON. If
--cookie or --auth-header is in use, raw secrets must never end up on
disk. These tests verify the redaction layer at the function level.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.auth import (
    redact_headers,
    redact_post_data,
    SENSITIVE_HEADER_NAMES,
)


class TestRedactHeaders(unittest.TestCase):

    def test_authorization_redacted(self):
        out = redact_headers({"Authorization": "Bearer abc123def456"})
        self.assertEqual(out["Authorization"], "<redacted>")

    def test_cookie_redacted_case_insensitive(self):
        out = redact_headers({"cookie": "session=secret123"})
        self.assertEqual(out["cookie"], "<redacted>")

    def test_set_cookie_redacted(self):
        out = redact_headers({"Set-Cookie": "session=abc; HttpOnly"})
        self.assertEqual(out["Set-Cookie"], "<redacted>")

    def test_csrf_token_redacted(self):
        out = redact_headers({"X-CSRF-Token": "abc"})
        self.assertEqual(out["X-CSRF-Token"], "<redacted>")

    def test_normal_headers_preserved(self):
        out = redact_headers({"Content-Type": "application/json",
                              "User-Agent": "Mozilla/5.0"})
        self.assertEqual(out["Content-Type"], "application/json")
        self.assertEqual(out["User-Agent"], "Mozilla/5.0")

    def test_empty_or_none(self):
        self.assertEqual(redact_headers(None), {})
        self.assertEqual(redact_headers({}), {})

    def test_sensitive_set_includes_modern_auth_headers(self):
        # The list should cover common modern auth headers; if you add
        # one, add it here too.
        for h in ("authorization", "cookie", "set-cookie", "x-api-key",
                  "x-auth-token", "x-csrf-token", "proxy-authorization"):
            self.assertIn(h, SENSITIVE_HEADER_NAMES)


class TestRedactPostData(unittest.TestCase):

    def test_none_passes_through(self):
        self.assertIsNone(redact_post_data(None))

    def test_empty_string(self):
        self.assertEqual(redact_post_data(""), "")

    def test_json_token_field_redacted(self):
        body = '{"username":"alice","password":"hunter2","ok":true}'
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn("hunter2", out)
        self.assertIn("<redacted>", out)
        # username preserved
        self.assertIn("alice", out)

    def test_form_encoded_token_redacted(self):
        body = "username=alice&token=ey1234&keepalive=1"
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn("ey1234", out)
        self.assertIn("alice", out)
        self.assertIn("keepalive=1", out)

    def test_bearer_in_body_redacted(self):
        body = "Authorization-like: Bearer abcdefghijklmnopqrstuvwxyz123"
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123", out)
        self.assertIn("Bearer <redacted>", out)

    def test_basic_auth_in_body_redacted(self):
        body = "header: Basic dXNlcjpwYXNzd29yZA=="
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn("dXNlcjpwYXNzd29yZA==", out)

    def test_otp_field_redacted(self):
        body = '{"otp": "123456"}'
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn('"123456"', out)

    def test_csrf_field_redacted(self):
        body = "csrf_token=abc123&action=delete"
        out = redact_post_data(body)
        assert out is not None
        self.assertNotIn("abc123", out)

    def test_non_secret_data_preserved(self):
        body = '{"product_id":42,"quantity":3,"notes":"please ship soon"}'
        out = redact_post_data(body)
        assert out is not None
        # Nothing here is secret
        self.assertIn("product_id", out)
        self.assertIn("42", out)
        self.assertIn("please ship soon", out)


if __name__ == "__main__":
    unittest.main()
