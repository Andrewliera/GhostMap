"""
Tests for output.workspace_ops.

These cover the workspace-aware workflow/verify/evidence/report bridge
and the migration import from a legacy per-scan JSON into a workspace.
"""

import json
import os
import sys
import shutil
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.workspace import Workspace
from output.workspace_ops import (
    attach_workspace_evidence,
    build_workspace_workflow,
    import_scan_into_workspace,
    render_workspace_report,
    render_workspace_workflow_markdown,
    resolve_workspace_finding,
    update_workspace_verification,
)


class WorkspaceOpsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "workspaces")
        os.makedirs(self.base)
        self.scope_path = os.path.join(self.tmp, "scope.yaml")
        with open(self.scope_path, "w") as f:
            f.write("program: test\nplatform: hackerone\n"
                    "in_scope:\n  hosts:\n    - example.com\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_workspace_with_finding(self) -> Workspace:
        ws = Workspace.create("op", scope_file=self.scope_path, base_dir=self.base)
        ws.register_scan({
            "pages": [{"url": "https://example.com"}],
            "idor_results": [{
                "url": "https://example.com/api/orders/123",
                "severity": "MEDIUM",
                "type": "idor_candidate",
                "params": [{"name": "user_id", "kind": "path_identifier"}],
            }],
            "risk_summary": {"grade": "MEDIUM", "score": 12},
        }, "scan-1")
        return ws


class TestBuildWorkspaceWorkflow(WorkspaceOpsTestCase):

    def test_empty_workspace(self):
        ws = Workspace.create("empty", scope_file=self.scope_path,
                              base_dir=self.base)
        wf = build_workspace_workflow(ws)
        self.assertEqual(wf["items"], [])
        self.assertEqual(wf["program"], "empty")
        # next_actions should still be informative
        self.assertTrue(len(wf["next_actions"]) > 0)

    def test_single_finding(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        self.assertEqual(len(wf["items"]), 1)
        item = wf["items"][0]
        self.assertTrue(item["id"].startswith("F-"))
        self.assertEqual(item["severity"], "MEDIUM")
        self.assertEqual(item["target"], "https://example.com/api/orders/123")

    def test_id_stable_after_verification(self):
        ws = self._make_workspace_with_finding()
        wf1 = build_workspace_workflow(ws)
        fid = wf1["items"][0]["id"]
        update_workspace_verification(ws, fid, status="testing")
        wf2 = build_workspace_workflow(ws)
        # Same ID, different verification status
        self.assertEqual(wf2["items"][0]["id"], fid)
        self.assertEqual(wf2["items"][0]["verification_status"], "testing")


class TestResolveFinding(WorkspaceOpsTestCase):

    def test_resolve_by_f_id(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        item = resolve_workspace_finding(ws, fid)
        self.assertIsNotNone(item)
        if item:
            self.assertEqual(item["id"], fid)

    def test_resolve_by_numeric_index(self):
        ws = self._make_workspace_with_finding()
        item = resolve_workspace_finding(ws, "1")
        self.assertIsNotNone(item)

    def test_resolve_default_returns_first(self):
        ws = self._make_workspace_with_finding()
        item = resolve_workspace_finding(ws, "")
        self.assertIsNotNone(item)

    def test_resolve_unknown_returns_none(self):
        ws = self._make_workspace_with_finding()
        self.assertIsNone(resolve_workspace_finding(ws, "F-doesnotexist"))
        self.assertIsNone(resolve_workspace_finding(ws, "99"))


class TestUpdateVerification(WorkspaceOpsTestCase):

    def test_update_by_f_id(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        update_workspace_verification(
            ws, fid, status="testing", note="reproduces in browser"
        )
        wf2 = build_workspace_workflow(ws)
        self.assertEqual(wf2["items"][0]["verification_status"], "testing")
        self.assertEqual(len(wf2["items"][0]["verification_notes"]), 1)

    def test_update_unknown_raises(self):
        ws = self._make_workspace_with_finding()
        with self.assertRaises(ValueError):
            update_workspace_verification(ws, "F-bogus", status="testing")


class TestAttachEvidence(WorkspaceOpsTestCase):

    def _write_evidence_file(self, content: str) -> str:
        path = os.path.join(self.tmp, "raw_request.txt")
        with open(path, "w") as f:
            f.write(content)
        return path

    def test_attach_request_file_creates_workspace_copy(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        src = self._write_evidence_file(
            "GET /api/orders/123 HTTP/1.1\n"
            "Authorization: Bearer secret_token_xyz\n"
        )
        bundle = attach_workspace_evidence(
            ws, fid, request_path=src, label="baseline request"
        )
        self.assertEqual(bundle["label"], "baseline request")
        self.assertTrue(bundle["id"].startswith("EV-"))
        # The raw file should be copied into the workspace evidence dir
        workspace_path = bundle["request"]["workspace_path"]
        self.assertTrue(os.path.exists(workspace_path))
        # Registry preview must NOT contain the secret
        preview = bundle["request"]["sanitized_preview"]
        self.assertNotIn("secret_token_xyz", preview)

    def test_attach_missing_file_raises(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        with self.assertRaises(FileNotFoundError):
            attach_workspace_evidence(
                ws, fid, request_path="/does/not/exist", label="x"
            )

    def test_attach_no_inputs_raises(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        with self.assertRaises(ValueError):
            attach_workspace_evidence(ws, fid)


class TestRenderWorkspaceReport(WorkspaceOpsTestCase):

    def test_renders_for_known_finding(self):
        ws = self._make_workspace_with_finding()
        wf = build_workspace_workflow(ws)
        fid = wf["items"][0]["id"]
        md = render_workspace_report(ws, fid)
        self.assertIn("Potential broken object-level authorization", md)
        # F-### must appear, not GM-###
        self.assertIn(fid, md)

    def test_unknown_finding_raises(self):
        ws = self._make_workspace_with_finding()
        with self.assertRaises(ValueError):
            render_workspace_report(ws, "F-bogus")

    def test_workflow_markdown_renders(self):
        ws = self._make_workspace_with_finding()
        md = render_workspace_workflow_markdown(ws)
        self.assertIn("# GhostMap Bug Bounty Workflow", md)
        self.assertIn("Triage Board", md)


class TestMigrationImport(WorkspaceOpsTestCase):

    def _make_legacy_scan(self) -> str:
        """Write a legacy scan JSON with GM-001 verification state to disk."""
        scan = {
            "pages": [{"url": "https://example.com"}],
            "scope": {"program": "test"},
            "idor_results": [{
                "url": "https://example.com/api/orders/123",
                "severity": "MEDIUM",
                "type": "idor_candidate",
                "params": [{"name": "user_id", "kind": "path_identifier"}],
            }],
            "verification": {
                "GM-001": {
                    "status": "testing",
                    "notes": [{"at": "2026-05-01T10:00:00", "text": "old note"}],
                    "evidence": [],
                    "history": [],
                }
            },
            "risk_summary": {"grade": "MEDIUM", "score": 10},
        }
        path = os.path.join(self.tmp, "legacy_scan.json")
        with open(path, "w") as f:
            json.dump(scan, f)
        return path

    def test_import_creates_registry_entry(self):
        ws = Workspace.create("imp", scope_file=self.scope_path,
                              base_dir=self.base)
        legacy = self._make_legacy_scan()
        summary = import_scan_into_workspace(ws, legacy)
        self.assertEqual(summary["registered_count"], 1)

    def test_import_migrates_legacy_verification(self):
        """GM-001 verification state should land on the new F-### entry."""
        ws = Workspace.create("mig", scope_file=self.scope_path,
                              base_dir=self.base)
        legacy = self._make_legacy_scan()
        summary = import_scan_into_workspace(ws, legacy)
        self.assertEqual(summary["migrated_verification_count"], 1)

        # The F- entry should have the old "testing" status and the old note
        wf = build_workspace_workflow(ws)
        item = wf["items"][0]
        self.assertEqual(item["verification_status"], "testing")
        notes = item.get("verification_notes") or []
        self.assertTrue(any("old note" in n.get("text", "") for n in notes))

    def test_import_missing_file_raises_via_open(self):
        ws = Workspace.create("oops", scope_file=self.scope_path,
                              base_dir=self.base)
        with self.assertRaises(FileNotFoundError):
            import_scan_into_workspace(ws, "/does/not/exist.json")


if __name__ == "__main__":
    unittest.main()
