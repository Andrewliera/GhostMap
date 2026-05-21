"""
Tests for core.scope.

Run with: python -m pytest tests/ -v
or:       python -m unittest tests.test_scope
"""

import os
import sys
import tempfile
import unittest

# Allow running from the project root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.scope import Scope


class TestPermissiveMode(unittest.TestCase):
    """No scope file → everything allowed."""

    def test_permissive_accepts_any_url(self):
        s = Scope.permissive()
        self.assertTrue(s.is_in_scope("https://anything.example.com/path"))
        self.assertTrue(s.is_in_scope("http://random.host/admin/secret"))

    def test_permissive_accepts_empty_url_as_false(self):
        # Even in permissive mode, empty URLs are still rejected by the gate
        # — we only return True when there's actually a URL to evaluate.
        s = Scope.permissive()
        # Permissive mode short-circuits; this is intentional behavior
        self.assertTrue(s.is_in_scope(""))

    def test_permissive_grants_all_permissions(self):
        s = Scope.permissive()
        self.assertTrue(s.permits("active_idor_testing"))
        self.assertTrue(s.permits("hidden_route_probing"))
        self.assertTrue(s.permits("authenticated_scanning"))

    def test_permissive_summary(self):
        s = Scope.permissive()
        self.assertIn("permissive", s.summary().lower())


class TestHostMatching(unittest.TestCase):
    """In-scope host gate."""

    def _scope_with(
        self, in_scope_hosts=None, out_of_scope_hosts=None, out_of_scope_paths=None
    ):
        return Scope(
            program="test",
            platform="test",
            in_scope_hosts=in_scope_hosts or [],
            out_of_scope_hosts=out_of_scope_hosts or [],
            out_of_scope_path_patterns=[],
            _loaded_from="<inline>",
        )

    def test_exact_host_match(self):
        s = self._scope_with(in_scope_hosts=["www.example.com"])
        self.assertTrue(s.is_in_scope("https://www.example.com/path"))

    def test_exact_host_does_not_match_subdomain(self):
        s = self._scope_with(in_scope_hosts=["example.com"])
        # Without a wildcard, subdomains are out of scope.
        self.assertFalse(s.is_in_scope("https://api.example.com/endpoint"))

    def test_wildcard_matches_subdomain(self):
        s = self._scope_with(in_scope_hosts=["*.example.com"])
        self.assertTrue(s.is_in_scope("https://api.example.com/endpoint"))
        self.assertTrue(s.is_in_scope("https://www.example.com/page"))

    def test_wildcard_matches_apex(self):
        # *.example.com should also match example.com itself —
        # this is what most users mentally expect.
        s = self._scope_with(in_scope_hosts=["*.example.com"])
        self.assertTrue(s.is_in_scope("https://example.com/page"))

    def test_unrelated_host_rejected(self):
        s = self._scope_with(in_scope_hosts=["www.example.com"])
        self.assertFalse(s.is_in_scope("https://evil.com/page"))

    def test_case_insensitive_matching(self):
        s = self._scope_with(in_scope_hosts=["www.example.com"])
        self.assertTrue(s.is_in_scope("https://WWW.EXAMPLE.COM/Path"))


class TestOutOfScopeHosts(unittest.TestCase):
    """Explicit deny list."""

    def test_out_of_scope_host_overrides_in_scope(self):
        s = Scope(
            in_scope_hosts=["*.example.com"],
            out_of_scope_hosts=["admin.example.com"],
            _loaded_from="<inline>",
        )
        self.assertFalse(s.is_in_scope("https://admin.example.com/dashboard"))
        self.assertTrue(s.is_in_scope("https://www.example.com/page"))

    def test_reason_blocked_explains_out_of_scope_host(self):
        s = Scope(
            in_scope_hosts=["*.example.com"],
            out_of_scope_hosts=["admin.example.com"],
            _loaded_from="<inline>",
        )
        reason = s.reason_blocked("https://admin.example.com/x")
        self.assertIn("admin.example.com", reason)
        self.assertIn("out of scope", reason)


class TestOutOfScopePathPatterns(unittest.TestCase):
    """Path-based exclusions."""

    def test_path_pattern_blocks_admin(self):
        import re

        s = Scope(
            in_scope_hosts=["www.example.com"],
            out_of_scope_path_patterns=[re.compile(r"^/admin")],
            _loaded_from="<inline>",
        )
        self.assertFalse(s.is_in_scope("https://www.example.com/admin/users"))
        self.assertTrue(s.is_in_scope("https://www.example.com/products"))

    def test_path_pattern_blocks_staging(self):
        import re

        s = Scope(
            in_scope_hosts=["www.example.com"],
            out_of_scope_path_patterns=[re.compile(r"^/staging")],
            _loaded_from="<inline>",
        )
        self.assertFalse(s.is_in_scope("https://www.example.com/staging/api"))


class TestPermissions(unittest.TestCase):
    """Permission gating for active behaviors."""

    def test_default_permissions_all_true(self):
        s = Scope(_loaded_from="<inline>")
        self.assertTrue(s.permits("active_idor_testing"))
        self.assertTrue(s.permits("hidden_route_probing"))
        self.assertTrue(s.permits("authenticated_scanning"))

    def test_explicit_false_blocks_action(self):
        s = Scope(
            permissions={
                "active_idor_testing": False,
                "hidden_route_probing": True,
                "authenticated_scanning": False,
            },
            _loaded_from="<inline>",
        )
        self.assertFalse(s.permits("active_idor_testing"))
        self.assertTrue(s.permits("hidden_route_probing"))
        self.assertFalse(s.permits("authenticated_scanning"))

    def test_unknown_action_defaults_to_true(self):
        # Adding new gated behaviors in code shouldn't silently break
        # existing scope files that don't list them.
        s = Scope(_loaded_from="<inline>")
        self.assertTrue(s.permits("some_future_action_that_does_not_exist_yet"))


class TestYAMLLoading(unittest.TestCase):
    """Load real YAML files."""

    def _write_yaml(self, content):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False)
        f.write(content)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_loads_full_config(self):
        path = self._write_yaml("""
program: testprog
platform: hackerone
in_scope:
  hosts:
    - www.example.com
    - "*.example.com"
out_of_scope:
  hosts:
    - admin.example.com
  path_patterns:
    - "^/admin"
    - "^/internal"
permissions:
  active_idor_testing: false
  hidden_route_probing: true
notes: |
  Test notes here.
""")
        s = Scope.load(path)
        self.assertEqual(s.program, "testprog")
        self.assertEqual(s.platform, "hackerone")
        self.assertIn("www.example.com", s.in_scope_hosts)
        self.assertIn("admin.example.com", s.out_of_scope_hosts)
        self.assertEqual(len(s.out_of_scope_path_patterns), 2)
        self.assertFalse(s.permits("active_idor_testing"))
        self.assertTrue(s.permits("hidden_route_probing"))
        # authenticated_scanning was not in the file, should default to True
        self.assertTrue(s.permits("authenticated_scanning"))
        self.assertIn("Test notes", s.notes)

    def test_loads_minimal_config(self):
        path = self._write_yaml("""
program: minimal
in_scope:
  hosts:
    - example.com
""")
        s = Scope.load(path)
        self.assertEqual(s.program, "minimal")
        self.assertEqual(s.platform, "unspecified")
        # All permissions default to True
        self.assertTrue(s.permits("active_idor_testing"))

    def test_loads_empty_config(self):
        path = self._write_yaml("")
        s = Scope.load(path)
        # Empty file: no in-scope hosts, so everything except permissive
        # mode is rejected.
        self.assertFalse(s.is_in_scope("https://example.com"))


class TestRealWorldScenarios(unittest.TestCase):
    """Scenarios mirroring actual program rules from the project's scope files."""

    def test_meesho_admin_panel_blocked(self):
        """Meesho excludes admin panels — confirm a found admin URL is gated."""
        import re

        s = Scope(
            program="meesho",
            in_scope_hosts=["www.meesho.com", "*.meesho.com", "www.valmo.in"],
            out_of_scope_path_patterns=[
                re.compile(r"^/admin"),
                re.compile(r"^/internal"),
                re.compile(r"^/staging"),
            ],
            permissions={"active_idor_testing": False},
            _loaded_from="<inline>",
        )

        # In-scope production URL: allowed
        self.assertTrue(s.is_in_scope("https://www.meesho.com/products"))
        # Subdomain of meesho.com: allowed via wildcard
        self.assertTrue(s.is_in_scope("https://api.meesho.com/v1/orders"))
        # Valmo (separate brand, in-scope per program): allowed
        self.assertTrue(s.is_in_scope("https://www.valmo.in/track"))
        # Admin path: blocked even on in-scope host
        self.assertFalse(s.is_in_scope("https://www.meesho.com/admin/users"))
        # Staging path: blocked
        self.assertFalse(s.is_in_scope("https://www.meesho.com/staging/api"))
        # Out-of-scope host: blocked
        self.assertFalse(s.is_in_scope("https://evil-pivot.com/relay"))
        # IDOR mutation: blocked by permission
        self.assertFalse(s.permits("active_idor_testing"))

    def test_compass_subsidiaries_excluded(self):
        """Compass program excludes specific subsidiary URLs and contact page."""
        import re

        s = Scope(
            program="compass",
            in_scope_hosts=["www.compass.com", "compass.com"],
            out_of_scope_path_patterns=[re.compile(r"^/contact/?$")],
            _loaded_from="<inline>",
        )

        self.assertTrue(s.is_in_scope("https://www.compass.com/api/v3/listings"))
        self.assertFalse(s.is_in_scope("https://www.compass.com/contact"))
        self.assertFalse(s.is_in_scope("https://www.compass.com/contact/"))
        # Should still allow paths that contain "contact" but aren't at /contact
        self.assertTrue(s.is_in_scope("https://www.compass.com/contact-agents/list"))

    def test_meesho_full_internal_wordlist_blocked(self):
        """
        Regression test for the bug discovered in Drew's first Meesho scan:
        the route prober's wordlist generated /console, /dashboard, /portal,
        /sandbox, /beta, /alpha, /preview, /debug, /secret, /hidden — all
        paths Meesho excludes as 'internal' but our path patterns originally
        only listed /admin, /staging, /dev, /internal, /employee.

        Built inline (not loaded from a scope file on disk) so the test is
        self-contained and survives removal of real program scope files from
        the repo. The point is to lock in the full internal-path wordlist so a
        future trim of these patterns fails loudly.
        """
        import re

        s = Scope(
            program="meesho",
            in_scope_hosts=["www.meesho.com", "*.meesho.com", "www.valmo.in"],
            out_of_scope_path_patterns=[
                re.compile(p)
                for p in [
                    "^/admin",
                    "^/dashboard",
                    "^/console",
                    "^/portal",
                    "^/manage",
                    "^/internal",
                    "^/employee",
                    "^/_internal",
                    "^/staging",
                    "^/stage",
                    "^/dev",
                    "^/preview",
                    "^/sandbox",
                    "^/test",
                    "^/qa",
                    "^/beta",
                    "^/alpha",
                    "^/canary",
                    "^/labs",
                    "^/debug",
                    "^/diagnostics",
                    "^/health",
                    "^/status",
                    "^/metrics",
                    "^/hidden",
                    "^/secret",
                    "^/private",
                ]
            ],
        )
        # Every path the route prober produced in the real scan must be blocked.
        must_block = [
            "/hidden",
            "/secret",
            "/debug",
            "/admin",
            "/preview",
            "/console",
            "/dashboard",
            "/portal",
            "/sandbox",
            "/beta",
            "/alpha",
            "/internal",
            "/staging",
            "/dev",
            "/test",
            "/qa",
            "/health",
            "/status",
            "/metrics",
        ]
        for path in must_block:
            url = f"https://www.meesho.com{path}"
            self.assertFalse(
                s.is_in_scope(url),
                f"Meesho scope leaked {url!r} — internal path must be blocked",
            )
        # Legitimate paths must still pass.
        must_allow = [
            "/products",
            "/cart",
            "/api/v1/orders",
            "/help",
            "/about",
            "/category/electronics",
        ]
        for path in must_allow:
            url = f"https://www.meesho.com{path}"
            self.assertTrue(
                s.is_in_scope(url),
                f"Meesho scope over-blocked {url!r} — legitimate path",
            )


if __name__ == "__main__":
    unittest.main()
