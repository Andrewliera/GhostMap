"""
Tests for core.workspace.

Covers workspace creation, scan registration, the stability of finding
IDs across re-scans, and verification updates.
"""

import os
import sys
import shutil
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.workspace import (
    Workspace,
    _fingerprint,
    _id_from_fingerprint,
    _normalize_target,
)


class WorkspaceTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "workspaces")
        os.makedirs(self.base)
        # Minimal scope file for create() to copy
        self.scope_path = os.path.join(self.tmp, "scope.yaml")
        with open(self.scope_path, "w") as f:
            f.write("program: test\nplatform: hackerone\n"
                    "in_scope:\n  hosts:\n    - example.com\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestWorkspaceCreate(WorkspaceTestCase):

    def test_create_makes_layout(self):
        ws = Workspace.create("testprog", scope_file=self.scope_path,
                              base_dir=self.base)
        self.assertTrue(os.path.isdir(os.path.join(ws.root, "scans")))
        self.assertTrue(os.path.isdir(os.path.join(ws.root, "reports")))
        self.assertTrue(os.path.isdir(os.path.join(ws.root, "evidence")))
        self.assertTrue(os.path.exists(ws.scope_path))
        self.assertTrue(os.path.exists(ws.findings_path))

    def test_create_rejects_invalid_name(self):
        for bad in ["TestProg", "test prog", "../etc", ""]:
            with self.assertRaises(ValueError):
                Workspace.create(bad, scope_file=self.scope_path,
                                 base_dir=self.base)

    def test_create_rejects_existing(self):
        Workspace.create("dup", scope_file=self.scope_path, base_dir=self.base)
        with self.assertRaises(FileExistsError):
            Workspace.create("dup", scope_file=self.scope_path,
                             base_dir=self.base)

    def test_load_finds_existing(self):
        Workspace.create("loadme", scope_file=self.scope_path,
                         base_dir=self.base)
        ws = Workspace.load("loadme", base_dir=self.base)
        self.assertEqual(ws.program, "loadme")

    def test_load_raises_on_missing(self):
        with self.assertRaises(FileNotFoundError):
            Workspace.load("nope", base_dir=self.base)

    def test_list_all(self):
        Workspace.create("a", scope_file=self.scope_path, base_dir=self.base)
        Workspace.create("b", scope_file=self.scope_path, base_dir=self.base)
        names = sorted(w.program for w in Workspace.list_all(base_dir=self.base))
        self.assertEqual(names, ["a", "b"])


class TestFingerprinting(unittest.TestCase):

    def test_normalize_target_collapses_numeric_ids(self):
        a = _normalize_target("https://example.com/api/orders/123")
        b = _normalize_target("https://example.com/api/orders/456")
        self.assertEqual(a, b)

    def test_normalize_target_collapses_uuids(self):
        a = _normalize_target(
            "https://example.com/u/5870d132-e5f2-474b-88d1-ff1bd6a6d188"
        )
        b = _normalize_target(
            "https://example.com/u/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        )
        self.assertEqual(a, b)

    def test_fingerprint_includes_param_signal(self):
        f1 = _fingerprint({
            "type": "idor_candidate",
            "target": "https://example.com/api/orders/123",
            "params": [{"name": "user_id", "kind": "path_identifier"}],
        })
        f2 = _fingerprint({
            "type": "idor_candidate",
            "target": "https://example.com/api/orders/456",
            "params": [{"name": "user_id", "kind": "path_identifier"}],
        })
        # Same param + same normalized target → same fingerprint
        self.assertEqual(f1, f2)

        f3 = _fingerprint({
            "type": "idor_candidate",
            "target": "https://example.com/api/orders/123",
            "params": [{"name": "order_id", "kind": "path_identifier"}],
        })
        # Different param → different fingerprint
        self.assertNotEqual(f1, f3)

    def test_id_from_fingerprint_stable(self):
        fp = "idor::https://example.com/x::user_id"
        self.assertEqual(_id_from_fingerprint(fp), _id_from_fingerprint(fp))

    def test_id_from_fingerprint_avoids_collision(self):
        fp = "idor::https://example.com/x::user_id"
        first = _id_from_fingerprint(fp)
        # Pretend the obvious 6-char prefix is already taken; we should get
        # a longer hex prefix.
        taken = {first}
        second = _id_from_fingerprint(fp, taken=taken)
        self.assertNotEqual(first, second)
        self.assertTrue(second.startswith("F-"))


class TestRegisterScan(WorkspaceTestCase):

    def _scan(self, target="https://example.com/api/orders/123"):
        return {
            "scope": {"program": "test"},
            "pages": [{"url": "https://example.com"}],
            "idor_results": [{
                "url": target,
                "severity": "MEDIUM",
                "type": "idor_candidate",
                "params": [{"name": "user_id", "kind": "path_identifier"}],
            }],
        }

    def test_first_scan_registers_finding(self):
        ws = Workspace.create("regtest", scope_file=self.scope_path,
                              base_dir=self.base)
        ws.register_scan(self._scan(), "scan-1")
        doc = ws.load_findings()
        findings = doc["findings"]
        self.assertEqual(len(findings), 1)
        fid = next(iter(findings))
        self.assertTrue(fid.startswith("F-"))
        self.assertEqual(findings[fid]["first_seen_scan"], "scan-1")
        self.assertEqual(findings[fid]["last_seen_scan"], "scan-1")

    def test_rescan_keeps_id_stable(self):
        """The whole point: same finding across two scans = same ID."""
        ws = Workspace.create("stable", scope_file=self.scope_path,
                              base_dir=self.base)
        ws.register_scan(self._scan("https://example.com/api/orders/123"),
                         "scan-1")
        first = ws.load_findings()["findings"]
        first_id = next(iter(first))

        # Different identifier value, same finding shape
        ws.register_scan(self._scan("https://example.com/api/orders/999"),
                         "scan-2")
        second = ws.load_findings()["findings"]

        # Same single ID, last_seen_scan updated
        self.assertEqual(set(second.keys()), {first_id})
        self.assertEqual(second[first_id]["first_seen_scan"], "scan-1")
        self.assertEqual(second[first_id]["last_seen_scan"], "scan-2")

    def test_different_finding_gets_different_id(self):
        ws = Workspace.create("multi", scope_file=self.scope_path,
                              base_dir=self.base)
        scan_a = self._scan("https://example.com/api/orders/123")
        scan_b = self._scan("https://example.com/api/products/123")
        ws.register_scan(scan_a, "scan-1")
        ws.register_scan(scan_b, "scan-2")
        findings = ws.load_findings()["findings"]
        self.assertEqual(len(findings), 2)

    def test_severity_bumps_up_but_never_down(self):
        ws = Workspace.create("sev", scope_file=self.scope_path,
                              base_dir=self.base)
        scan = self._scan()
        scan["idor_results"][0]["severity"] = "LOW"
        ws.register_scan(scan, "scan-1")
        # Re-scan with a higher severity for the same finding
        scan2 = self._scan()
        scan2["idor_results"][0]["severity"] = "HIGH"
        ws.register_scan(scan2, "scan-2")
        findings = ws.load_findings()["findings"]
        fid = next(iter(findings))
        self.assertEqual(findings[fid]["severity"], "HIGH")


class TestVerificationUpdates(WorkspaceTestCase):

    def _setup_with_finding(self):
        ws = Workspace.create("vtest", scope_file=self.scope_path,
                              base_dir=self.base)
        ws.register_scan({
            "idor_results": [{
                "url": "https://example.com/api/orders/123",
                "severity": "MEDIUM",
                "type": "idor_candidate",
                "params": [{"name": "user_id", "kind": "path_identifier"}],
            }]
        }, "scan-1")
        fid = next(iter(ws.load_findings()["findings"]))
        return ws, fid

    def test_update_status(self):
        ws, fid = self._setup_with_finding()
        ws.update_verification(fid, status="testing")
        v = ws.load_findings()["findings"][fid]["verification"]
        self.assertEqual(v["status"], "testing")
        self.assertEqual(len(v["history"]), 1)

    def test_update_with_note_and_evidence(self):
        ws, fid = self._setup_with_finding()
        ws.update_verification(
            fid,
            status="testing",
            note="reproduces in browser",
            evidence=["evidence/req.txt"],
        )
        v = ws.load_findings()["findings"][fid]["verification"]
        self.assertEqual(v["status"], "testing")
        self.assertEqual(len(v["notes"]), 1)
        self.assertEqual(v["notes"][0]["text"], "reproduces in browser")
        self.assertEqual(len(v["evidence"]), 1)
        self.assertEqual(v["evidence"][0]["value"], "evidence/req.txt")

    def test_update_unknown_finding_raises(self):
        ws, _ = self._setup_with_finding()
        with self.assertRaises(ValueError):
            ws.update_verification("F-doesnotexist", status="testing")


if __name__ == "__main__":
    unittest.main()
