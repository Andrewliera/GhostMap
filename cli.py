import os
import json
import argparse
import datetime
import sys
from typing import Dict
from core.crawler import GhostCrawler
from core.scope import Scope
from analyzer.security import SecurityAnalyzer
from output.html_report import render as render_html_report
from analyzer.discovery import DiscoveryAnalyzer
from analyzer.response import ResponseAnalyzer
from analyzer.endpoint_priority import EndpointPriorityAnalyzer
from graph.builder import GraphBuilder
from analyzer.recommendations import RecommendationEngine
from analyzer.auto_tester import AutoTester
from analyzer.bug_detector import BugDetector
from analyzer.idor_detector import IDORDetector
from analyzer.idor_auto_tester import IDORAutoTester
from analyzer.exploit_view import ExploitView
from core.auth import build_auth_headers, auth_header_summary
from output.bounty_report import (
    load_scan,
    render_workflow_markdown,
    render_bounty_report_markdown,
    save_text,
)
from output.verification import (
    ALLOWED_STATUSES,
    list_verifications,
    render_verification_markdown,
    save_scan,
    update_verification,
)
from output.evidence import (
    add_evidence_bundle,
    render_evidence_markdown,
    save_evidence_update,
)


def normalize_input_url(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def sanitize_output(output):
    """
    Defense-in-depth: scrub anything in the output dict that could leak
    secrets when the JSON or HTML is shared. The crawler already redacts
    request/response headers and POST bodies at capture time, but we
    re-run the redaction here so that any future code path that adds to
    network_calls without going through the crawler still gets sanitized.
    """
    from core.auth import redact_headers, redact_post_data

    clean = dict(output)

    clean_pages = []
    for page in output.get("pages", []):
        p = dict(page)
        if "html" in p:
            p["html_preview"] = p["html"][:1000]
            del p["html"]
        clean_pages.append(p)
    clean["pages"] = clean_pages

    # Network call redaction pass.
    clean_calls = []
    for call in output.get("network_calls") or []:
        c = dict(call)
        if "headers" in c and isinstance(c["headers"], dict):
            c["headers"] = redact_headers(c["headers"])
        if "post_data" in c:
            c["post_data"] = redact_post_data(c.get("post_data"))
        # Body previews can also embed Set-Cookie or token JSON; run them
        # through the same body-redaction pass.
        if "body_preview" in c and isinstance(c["body_preview"], str):
            c["body_preview"] = redact_post_data(c["body_preview"]) or ""
        clean_calls.append(c)
    if clean_calls:
        clean["network_calls"] = clean_calls

    return clean


def run_workflow_cli(argv=None):
    parser = argparse.ArgumentParser(
        prog="ghostmap workflow",
        description="Generate a bug bounty triage workflow.",
    )
    parser.add_argument(
        "report_json",
        nargs="?",
        help="GhostMap JSON report path (omit when using --workspace)",
    )
    parser.add_argument(
        "--workspace",
        "-w",
        help="Read findings from a workspace registry with stable F-### IDs",
    )
    parser.add_argument("--output", "-o", help="Write workflow markdown to this path")
    args = parser.parse_args(argv)

    if args.workspace:
        from core.workspace import Workspace
        from output.workspace_ops import render_workspace_workflow_markdown
        try:
            ws = Workspace.load(args.workspace)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        markdown = render_workspace_workflow_markdown(ws)
        out_path = args.output or os.path.join(ws.reports_dir, "workflow.md")
        save_text(out_path, markdown)
        print(f"[+] Bug bounty workflow saved to {out_path}")
        return

    if not args.report_json:
        parser.error("either report_json or --workspace is required")

    scan = load_scan(args.report_json)
    markdown = render_workflow_markdown(scan)

    if args.output:
        save_text(args.output, markdown)
        print(f"[+] Bug bounty workflow saved to {args.output}")
    else:
        print(markdown)


def run_report_cli(argv=None):
    parser = argparse.ArgumentParser(
        prog="ghostmap report",
        description="Generate a conservative bug bounty report draft.",
    )
    parser.add_argument(
        "report_json",
        nargs="?",
        help="GhostMap JSON report path (omit when using --workspace)",
    )
    parser.add_argument(
        "--workspace",
        "-w",
        help="Read findings from a workspace registry",
    )
    parser.add_argument(
        "--finding",
        "-f",
        default="1",
        help="Workflow item number, GM-### ID, or F-### ID. Default: 1",
    )
    parser.add_argument("--output", "-o", help="Write report markdown to this path")
    args = parser.parse_args(argv)

    if args.workspace:
        from core.workspace import Workspace
        from output.workspace_ops import (
            render_workspace_report,
            resolve_workspace_finding,
        )
        try:
            ws = Workspace.load(args.workspace)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        try:
            markdown = render_workspace_report(ws, args.finding)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        # Resolve again to get the stable ID for the filename
        item = resolve_workspace_finding(ws, args.finding)
        fid = item["id"] if item else args.finding
        timestamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
        out_path = args.output or os.path.join(
            ws.reports_dir, f"{fid}_{timestamp}.md"
        )
        save_text(out_path, markdown)
        print(f"[+] Bug bounty report draft saved to {out_path}")
        return

    if not args.report_json:
        parser.error("either report_json or --workspace is required")

    scan = load_scan(args.report_json)
    try:
        markdown = render_bounty_report_markdown(scan, finding=args.finding)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(2)

    if args.output:
        save_text(args.output, markdown)
        print(f"[+] Bug bounty report draft saved to {args.output}")
    else:
        print(markdown)




def run_evidence_cli(argv=None):
    parser = argparse.ArgumentParser(
        prog="ghostmap evidence",
        description="Attach sanitized request/response evidence to a workflow item.",
    )
    parser.add_argument(
        "report_json",
        nargs="?",
        help="GhostMap JSON report path (omit when using --workspace)",
    )
    parser.add_argument(
        "--workspace",
        "-w",
        help="Attach evidence to a finding in a workspace registry",
    )
    parser.add_argument(
        "--finding",
        "-f",
        help="Workflow item index, GM-### ID, or F-### ID. Required when attaching.",
    )
    parser.add_argument("--request", help="Path to a raw request text file to sanitize and attach")
    parser.add_argument("--response", help="Path to a raw response text file to sanitize and attach")
    parser.add_argument("--note", help="Short sanitized note describing the evidence")
    parser.add_argument("--label", help="Human-readable evidence label")
    parser.add_argument("--max-chars", type=int, default=6000, help="Maximum sanitized preview chars per file")
    parser.add_argument("--markdown", action="store_true", help="Print stored evidence bundles as markdown")
    parser.add_argument(
        "--output",
        "-o",
        help="Write updated report JSON or rendered markdown to this path. JSON updates modify input in place when omitted.",
    )
    args = parser.parse_args(argv)

    if args.workspace:
        from core.workspace import Workspace
        from output.workspace_ops import attach_workspace_evidence
        try:
            ws = Workspace.load(args.workspace)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)

        if args.markdown:
            # Render evidence bundles from workspace findings
            doc = ws.load_findings()
            findings = doc.get("findings") or {}
            lines = ["# GhostMap Workspace Evidence", ""]
            for fid, entry in findings.items():
                bundles = (entry.get("verification") or {}).get("evidence_bundles") or []
                if not bundles and args.finding:
                    continue
                lines.append(f"## {fid} — {entry.get('target', '')}")
                if not bundles:
                    lines.append("No sanitized evidence bundles attached.")
                    lines.append("")
                    continue
                for b in bundles:
                    lines.append(f"### {b.get('id')} — {b.get('label', '')}")
                    if b.get("note"):
                        lines.append(f"Note: {b.get('note')}")
                    lines.append("")
                    for kind in ("request", "response"):
                        part = b.get(kind)
                        if not part:
                            continue
                        lines.append(f"#### Sanitized {kind}")
                        lines.append(f"- Source: `{part.get('original_path', '')}`")
                        lines.append(f"- Workspace copy: `{part.get('workspace_path', '')}`")
                        lines.append(f"- SHA-256: `{part.get('sha256', '')}`")
                        lines.append("```text")
                        lines.append(part.get("sanitized_preview") or "")
                        lines.append("```")
                        lines.append("")
            markdown = "\n".join(lines).rstrip() + "\n"
            if args.output:
                save_text(args.output, markdown)
                print(f"[+] Evidence markdown saved to {args.output}")
            else:
                print(markdown)
            return

        if not args.finding:
            print("[!] --finding is required when attaching evidence", file=sys.stderr)
            sys.exit(2)

        try:
            bundle = attach_workspace_evidence(
                ws,
                finding=args.finding,
                request_path=args.request,
                response_path=args.response,
                label=args.label,
                note=args.note,
                max_chars=args.max_chars,
            )
        except (ValueError, FileNotFoundError) as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        print(f"[+] Evidence attached: {bundle['id']} ({bundle['label']})")
        return

    if not args.report_json:
        parser.error("either report_json or --workspace is required")

    scan = load_scan(args.report_json)

    if args.markdown:
        try:
            markdown = render_evidence_markdown(scan, finding=args.finding)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        if args.output:
            save_text(args.output, markdown)
            print(f"[+] Evidence markdown saved to {args.output}")
        else:
            print(markdown)
        return

    if not args.finding:
        print("[!] --finding is required when attaching evidence", file=sys.stderr)
        sys.exit(2)

    try:
        updated = add_evidence_bundle(
            scan,
            finding=args.finding,
            request_path=args.request,
            response_path=args.response,
            note=args.note,
            label=args.label,
            max_chars=args.max_chars,
        )
    except (ValueError, FileNotFoundError) as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(2)

    output_path = args.output or args.report_json
    save_evidence_update(output_path, updated)
    print(f"[+] Evidence attached in {output_path}")


def run_verify_cli(argv=None):
    parser = argparse.ArgumentParser(
        prog="ghostmap verify",
        description="Track manual verification status for workflow items.",
    )
    parser.add_argument(
        "report_json",
        nargs="?",
        help="GhostMap JSON report path (omit when using --workspace)",
    )
    parser.add_argument(
        "--workspace",
        "-w",
        help="Update verification in a workspace registry",
    )
    parser.add_argument(
        "--finding",
        "-f",
        help="Workflow item index, GM-### ID, or F-### ID",
    )
    parser.add_argument(
        "--status",
        choices=sorted(ALLOWED_STATUSES),
        help="Verification status to set",
    )
    parser.add_argument("--note", action="append", default=[], help="Add a verification note. Repeatable.")
    parser.add_argument("--evidence", action="append", default=[], help="Attach an evidence path or short sanitized evidence label. Repeatable.")
    parser.add_argument("--list", action="store_true", help="List verification state for workflow items")
    parser.add_argument("--markdown", action="store_true", help="Print the verification tracker as markdown")
    parser.add_argument(
        "--output",
        "-o",
        help="Write updated report JSON to this path instead of modifying the input report in place.",
    )
    args = parser.parse_args(argv)

    if args.workspace:
        from core.workspace import Workspace
        from output.workspace_ops import (
            update_workspace_verification,
            build_workspace_workflow,
        )
        try:
            ws = Workspace.load(args.workspace)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)

        if args.list or args.markdown:
            workflow = build_workspace_workflow(ws)
            if args.markdown:
                lines = ["# Workspace Verification Tracker", ""]
                lines.append(f"Program: {workflow.get('program')}")
                lines.append("")
                lines.append("| ID | Status | Severity | Target |")
                lines.append("|---|---|---|---|")
                for item in workflow.get("items") or []:
                    lines.append(
                        f"| {item.get('id')} | "
                        f"{item.get('verification_status', 'candidate')} | "
                        f"{item.get('severity', 'INFO')} | "
                        f"{item.get('target', '')} |"
                    )
                print("\n".join(lines))
            else:
                for item in workflow.get("items") or []:
                    print(
                        f"{item.get('id')} "
                        f"[{item.get('verification_status', 'candidate')}] "
                        f"{item.get('severity')} {item.get('target')}"
                    )
            return

        if not args.finding:
            print(
                "[!] --finding is required (use --list to see all findings)",
                file=sys.stderr,
            )
            sys.exit(2)

        notes_joined = "\n".join(args.note) if args.note else None
        try:
            update_workspace_verification(
                ws,
                finding=args.finding,
                status=args.status,
                note=notes_joined,
                evidence=args.evidence or None,
            )
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        print(f"[+] verification updated for {args.finding} in workspace {ws.program}")
        return

    if not args.report_json:
        parser.error("either report_json or --workspace is required")

    scan = load_scan(args.report_json)

    if args.list or args.markdown:
        if args.markdown:
            print(render_verification_markdown(scan))
        else:
            for row in list_verifications(scan):
                print(
                    f"{row.get('id')} [{row.get('verification_status')}] "
                    f"{row.get('severity')} {row.get('target')}"
                )
        return

    if not args.finding:
        print("[!] --finding is required unless --list or --markdown is used", file=sys.stderr)
        sys.exit(2)

    if not args.status and not args.note and not args.evidence:
        print("[!] provide --status, --note, or --evidence to update verification", file=sys.stderr)
        sys.exit(2)

    try:
        updated = update_verification(
            scan,
            finding=args.finding,
            status=args.status,
            note="\n".join(args.note) if args.note else None,
            evidence=args.evidence,
        )
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(2)

    output_path = args.output or args.report_json
    save_scan(output_path, updated)
    print(f"[+] Verification updated in {output_path}")


def run_workspace_cli(argv=None):
    """
    Subcommand for managing program workspaces.

    Subcommands:
      init <program> [--scope-file PATH]  Create a new workspace.
      list                                 List all workspaces.
      info <program>                       Show workspace summary.
      sync-scope <program>                 Refresh scope.yaml from scopes/.
    """
    from core.workspace import Workspace

    parser = argparse.ArgumentParser(
        prog="ghostmap workspace",
        description="Manage GhostMap program workspaces.",
    )
    parser.add_argument(
        "action",
        choices=["init", "list", "info", "sync-scope", "import"],
        help="Workspace action to perform",
    )
    parser.add_argument("program", nargs="?", help="Program name (e.g. meesho)")
    parser.add_argument(
        "--scope-file",
        help="Scope file to copy into the workspace (init only)",
    )
    parser.add_argument(
        "scan_path",
        nargs="?",
        help="Scan JSON path to import into the workspace (import only)",
    )
    args = parser.parse_args(argv)

    if args.action == "list":
        workspaces = Workspace.list_all()
        if not workspaces:
            print("No workspaces yet.")
            print("Create one with: ghostmap workspace init <program>")
            return
        print(f"Found {len(workspaces)} workspace(s):")
        for ws in workspaces:
            scans = len(ws.list_scans())
            doc = ws.load_findings()
            findings_count = len(doc.get("findings") or {})
            print(f"  {ws.program:<20} scans={scans:<3} findings={findings_count}")
        return

    if not args.program:
        parser.error(f"action {args.action!r} requires a program name")

    if args.action == "init":
        scope_file = args.scope_file
        if not scope_file:
            # Default: scopes/<program>.yaml
            candidate = os.path.join("scopes", f"{args.program}.yaml")
            if os.path.exists(candidate):
                scope_file = candidate
                print(f"[+] using default scope file: {candidate}")
            else:
                print(
                    f"[!] no --scope-file provided and {candidate} does not exist.",
                    file=sys.stderr,
                )
                print(
                    "    create the scope file first or pass --scope-file <path>",
                    file=sys.stderr,
                )
                sys.exit(2)
        try:
            ws = Workspace.create(args.program, scope_file=scope_file)
        except FileExistsError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        print(f"[+] workspace created at {ws.root}")
        print("    scans/   reports/   evidence/   findings.json   scope.yaml")
        return

    if args.action == "info":
        try:
            ws = Workspace.load(args.program)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        doc = ws.load_findings()
        findings = doc.get("findings") or {}
        scans = ws.list_scans()
        scans_log = doc.get("scans_log") or []
        print(f"workspace:  {ws.program}")
        print(f"root:       {ws.root}")
        print(f"platform:   {doc.get('platform') or '(unknown)'}")
        print(f"scans:      {len(scans)}")
        if scans:
            print(f"  latest:   {os.path.basename(scans[-1])}")
        print(f"findings:   {len(findings)}")
        statuses: Dict[str, int] = {}
        for f in findings.values():
            s = (f.get("verification") or {}).get("status", "candidate")
            statuses[s] = statuses.get(s, 0) + 1
        for status in sorted(statuses):
            print(f"  {status}: {statuses[status]}")
        if scans_log:
            print()
            print("recent scan history:")
            for log_entry in scans_log[-5:]:
                target = log_entry.get("target_url", "")[:50]
                grade = log_entry.get("risk_grade", "")
                score = log_entry.get("risk_score", 0)
                n_registered = len(log_entry.get("findings_registered") or [])
                print(
                    f"  {log_entry.get('at', '')[:19]}  "
                    f"grade={grade} score={score} "
                    f"registered={n_registered}  {target}"
                )
        return

    if args.action == "import":
        try:
            ws = Workspace.load(args.program)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        if not args.scan_path:
            print(
                "[!] scan_path is required for import (positional arg after program name)",
                file=sys.stderr,
            )
            sys.exit(2)
        if not os.path.exists(args.scan_path):
            print(f"[!] scan file not found: {args.scan_path}", file=sys.stderr)
            sys.exit(2)
        from output.workspace_ops import import_scan_into_workspace
        try:
            summary = import_scan_into_workspace(ws, args.scan_path)
        except (ValueError, json.JSONDecodeError) as e:
            print(f"[!] import failed: {e}", file=sys.stderr)
            sys.exit(2)
        print(f"[+] imported {args.scan_path} into workspace {ws.program}")
        print(f"    scan id: {summary['scan_id']}")
        print(f"    registered: {summary['registered_count']} new finding(s)")
        if summary["migrated_verification_count"]:
            print(
                f"    migrated verification: {summary['migrated_verification_count']} "
                f"entry/entries (GM-### → F-###)"
            )
        return

    if args.action == "sync-scope":
        try:
            ws = Workspace.load(args.program)
        except FileNotFoundError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        source = args.scope_file or os.path.join("scopes", f"{args.program}.yaml")
        if not os.path.exists(source):
            print(f"[!] source scope not found: {source}", file=sys.stderr)
            sys.exit(2)
        import shutil
        shutil.copyfile(source, ws.scope_path)
        print(f"[+] {ws.scope_path} updated from {source}")
        return


def run():
    if len(sys.argv) > 1 and sys.argv[1] == "workspace":
        run_workspace_cli(sys.argv[2:])
        return

    if len(sys.argv) > 1 and sys.argv[1] == "workflow":
        run_workflow_cli(sys.argv[2:])
        return

    if len(sys.argv) > 1 and sys.argv[1] == "report":
        run_report_cli(sys.argv[2:])
        return

    if len(sys.argv) > 1 and sys.argv[1] == "verify":
        run_verify_cli(sys.argv[2:])
        return

    if len(sys.argv) > 1 and sys.argv[1] == "evidence":
        run_evidence_cli(sys.argv[2:])
        return

    parser = argparse.ArgumentParser()
    parser.add_argument("url", help="Target URL")
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show full detailed GhostMap output",
    )
    parser.add_argument(
        "--auto-test",
        "-at",
        action="store_true",
        help="Run safe non-destructive automated endpoint checks",
    )
    parser.add_argument(
        "--auto-test-limit",
        "-atl",
        type=int,
        default=3,
        help="Maximum priority endpoints to auto-test",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON report to stdout",
    )

    parser.add_argument(
        "--output",
        "-o",
        help="Write GhostMap report to a JSON file",
    )
    parser.add_argument(
        "--limit",
        "-l",
        type=int,
        default=10,
        help="Maximum number of pages to crawl",
    )

    parser.add_argument(
        "--timeout",
        "-t",
        type=int,
        default=7000,
        help="Navigation timeout in milliseconds",
    )
    parser.add_argument(
        "--bug-detect",
        "-bd",
        action="store_true",
        help="Run safe bug-detection checks against prioritized endpoints",
    )

    parser.add_argument(
        "--idor",
        action="store_true",
        help="Detect IDOR candidate endpoints from identifier-like parameters",
    )
    parser.add_argument(
        "--idor-test",
        action="store_true",
        help="Run safe IDOR mutation checks against IDOR candidates",
    )
    parser.add_argument(
        "--scope-file",
        "-s",
        help=(
            "Path to a YAML scope file describing in-scope hosts, "
            "out-of-scope paths, and active-test permissions for the "
            "target program. When omitted, GhostMap runs in permissive "
            "mode (all URLs treated as in scope)."
        ),
    )
    parser.add_argument(
        "--workspace",
        "-w",
        help=(
            "Run inside a program workspace. Loads scope from "
            "workspaces/<program>/scope.yaml, saves the scan into "
            "workspaces/<program>/scans/, and registers findings "
            "in the workspace's findings.json registry with stable "
            "F-### IDs that survive re-scans."
        ),
    )
    parser.add_argument(
        "--html-report",
        nargs="?",
        const="__auto__",
        default=None,
        help=(
            "Write an HTML dashboard report. Pass a path to control "
            "the filename, or use the flag bare for auto-naming "
            "alongside the JSON output."
        ),
    )

    parser.add_argument(
        "--cookie",
        help="Runtime Cookie header for authorized authenticated scans. Requires scope permission authenticated_scanning when a scope file is used.",
    )
    parser.add_argument(
        "--auth-header",
        help="Runtime Authorization header value, e.g. 'Bearer ...'. Requires scope permission authenticated_scanning when a scope file is used.",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Additional runtime request header in 'Name: value' form. Repeatable.",
    )
    parser.add_argument(
        "--replay-original-method",
        action="store_true",
        help="Replay captured method/body for IDOR tests instead of simple GET-only checks.",
    )
    args = parser.parse_args()
    verbose = args.verbose
    url = normalize_input_url(args.url)

    try:
        auth_headers = build_auth_headers(
            cookie=args.cookie,
            auth_header=args.auth_header,
            extra_headers=args.header,
        )
    except ValueError as e:
        print(f"[!] invalid header: {e}", file=sys.stderr)
        sys.exit(2)

    # If --workspace was given, look up its scope file and use it.
    workspace_obj = None
    if args.workspace:
        try:
            from core.workspace import Workspace
            workspace_obj = Workspace.load(args.workspace)
        except FileNotFoundError:
            print(
                f"[!] workspace not found: workspaces/{args.workspace}",
                file=sys.stderr,
            )
            print(
                f"    create one with: ghostmap workspace init {args.workspace}",
                file=sys.stderr,
            )
            sys.exit(2)
        # Workspace's scope file overrides --scope-file unless caller
        # explicitly passed --scope-file (we still let them override).
        if not args.scope_file and os.path.exists(workspace_obj.scope_path):
            args.scope_file = workspace_obj.scope_path
        # Stash the workspace object on args for the save path to find.
        args._workspace_obj = workspace_obj

    # Load scope first — every active behavior gates against it.
    if args.scope_file:
        try:
            scope = Scope.load(args.scope_file)
        except FileNotFoundError:
            print(f"[!] scope file not found: {args.scope_file}", file=sys.stderr)
            sys.exit(2)
        except Exception as e:
            print(f"[!] failed to load scope file: {e}", file=sys.stderr)
            sys.exit(2)

        if not scope.is_in_scope(url):
            print(
                f"[!] target URL {url!r} is not in scope for program "
                f"{scope.program!r}. Refusing to scan.",
                file=sys.stderr,
            )
            print(f"    reason: {scope.reason_blocked(url)}", file=sys.stderr)
            sys.exit(2)
    else:
        scope = Scope.permissive()

    if auth_headers and not scope.permits("authenticated_scanning"):
        print(
            f"[!] authenticated scanning is not permitted under scope {scope.program!r}. Refusing to use runtime auth headers.",
            file=sys.stderr,
        )
        sys.exit(2)

    print(f"[+] {scope.summary()}")
    if auth_headers:
        print(f"[+] authenticated runtime headers enabled: {', '.join(auth_header_summary(auth_headers))}")

    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    crawler = GhostCrawler(url, limit=args.limit, timeout_ms=args.timeout, scope=scope, auth_headers=auth_headers)
    pages = crawler.crawl()
    network = crawler.network_calls

    analyzer = SecurityAnalyzer()

    # FIRST: analyze pages
    findings = analyzer.analyze(pages)
    entry_points = analyzer.find_entry_points(pages)

    # THEN: analyze network
    network_findings = analyzer.analyze_network(network)

    # now Analyze Response
    response_analyzer = ResponseAnalyzer()
    response_analysis = response_analyzer.analyze(network)

    # COMBINE
    findings.extend(network_findings)
    findings.extend(response_analysis["response_findings"])

    findings = analyzer.deduplicate(findings)
    findings = analyzer.score(findings)

    # next analyze endpoints
    endpoint_priority_analyzer = EndpointPriorityAnalyzer()
    prioritized_endpoints = endpoint_priority_analyzer.prioritize(
        response_analysis=response_analysis,
        findings=findings,
    )

    recommendation_engine = RecommendationEngine()
    recommendations = recommendation_engine.build(
        prioritized_endpoints=prioritized_endpoints,
        findings=findings,
    )

    auto_tests = []
    idor_results = []
    bug_results = []
    idor_auto_tests = []

    if args.auto_test:
        auto_tester = AutoTester()
        auto_tests = auto_tester.run(
            prioritized_endpoints,
            max_endpoints=args.auto_test_limit,
        )

    if args.idor:
        idor_detector = IDORDetector()
        idor_results = idor_detector.run(prioritized_endpoints)

    if args.bug_detect:
        bug_detector = BugDetector()
        bug_results = bug_detector.run(prioritized_endpoints)

    if args.idor_test:
        idor_auto_tester = IDORAutoTester(
            scope=scope,
            auth_headers=auth_headers,
            replay_original_method=args.replay_original_method,
        )
        idor_auto_tests = idor_auto_tester.run(idor_results)

    multi_paths = analyzer.build_multi_step_paths(entry_points, network, findings)

    #  Attack paths (already scored inside analyzer)
    paths = analyzer.build_attack_paths(entry_points, pages, network, findings)
    attack_surface = analyzer.build_attack_surface(findings, paths)
    form_api_correlations = analyzer.correlate_forms_to_apis(pages, network, findings)
    discovery_analyzer = DiscoveryAnalyzer(scope=scope)

    discovery = discovery_analyzer.run(url, pages)

    # discovery = {"clues": {}, "candidates": [], "interactions": [], "discoveries": []}

    risk_summary = analyzer.build_risk_summary(
        findings=findings,
        paths=paths,
        multi_paths=multi_paths,
        discoveries=discovery["discoveries"],
        prioritized_endpoints=prioritized_endpoints,
    )

    exploit_view = ExploitView().build(
        attack_paths=paths,
        idor_results=idor_results,
        bug_results=bug_results,
        prioritized_endpoints=prioritized_endpoints,
    )

    graph = GraphBuilder().build(pages, findings, network)

    output = {
        "scope": {
            "program": scope.program,
            "platform": scope.platform,
            "permissive": scope.is_permissive,
            "loaded_from": scope._loaded_from,
            "skipped_out_of_scope": getattr(crawler, "skipped_out_of_scope", []),
            "authenticated_runtime_headers": auth_header_summary(auth_headers),
            "replay_original_method": args.replay_original_method,
        },
        "pages": pages,
        "network": network,
        "entry_points": entry_points,
        "graph": graph,
        "findings": findings,
        "attack_paths": paths,
        "multi_step_paths": multi_paths,
        "form_api_correlations": form_api_correlations,
        "discovery": discovery,
        "response_analysis": response_analysis,
        "prioritized_endpoints": prioritized_endpoints,
        "risk_summary": risk_summary,
        "recommendations": recommendations,
        "auto_tests": auto_tests,
        "bug_results": bug_results,
        "idor_results": idor_results,
        "idor_auto_tests": idor_auto_tests,
        "exploit_view": exploit_view,
    }

    sanitized = sanitize_output(output)
    filepath = None

    # If --workspace was passed, route everything through the workspace.
    workspace = getattr(args, "_workspace_obj", None)

    if workspace is not None:
        scan_path = workspace.save_scan(sanitized, url)
        filepath = scan_path
        scan_id = os.path.splitext(os.path.basename(scan_path))[0]
        try:
            workspace.register_scan(sanitized, scan_id)
            print(f"\n[+] Scan saved to {scan_path}")
            print(f"[+] Findings registered in {workspace.findings_path}")
        except Exception as e:
            print(f"[!] failed to register findings: {e}")
    elif args.output:
        # --output sends to result/ for explicit named outputs.
        base_dir = "result"
        os.makedirs(base_dir, exist_ok=True)
        filename = os.path.basename(args.output)
        filepath = os.path.join(base_dir, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(sanitized, f, indent=2)
        print(f"\n[+] Report saved to {filepath}")
    else:
        # Default: scans/<host>_<timestamp>.json. The old "output/"
        # directory mixed code modules with scan data, which made it
        # too easy to delete a renderer by accident. scans/ is data only.
        base_dir = "scans"
        os.makedirs(base_dir, exist_ok=True)
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{url.replace('https://', '').replace('/', '_')}_{timestamp}.json"
        filepath = os.path.join(base_dir, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(sanitized, f, indent=2)
        print(f"\n[+] Auto-saved report to {filepath}")

    # --html-report argument
    if args.html_report is not None:
        if args.html_report == "__auto__":
            if filepath is None:
                html_filepath = "ghostmap_report.html"
            else:
                html_filepath = os.path.splitext(filepath)[0] + ".html"
        else:
            html_filepath = args.html_report
            os.makedirs(os.path.dirname(html_filepath) or ".", exist_ok=True)

        try:
            html_doc = render_html_report(sanitized)
            with open(html_filepath, "w", encoding="utf-8") as f:
                f.write(html_doc)
            print(f"[+] HTML dashboard saved to {html_filepath}")
        except Exception as e:
            print(f"[!] failed to render HTML report: {e}")

    # --json argument
    if args.json:
        print(json.dumps(sanitize_output(output), indent=2))
        return

    # -- idor argument
    print("\n=== IDOR Candidates ===")
    for item in idor_results:
        print(
            f"[{item['severity']}][{item['confidence']}] {item['type']} → {item['url']}"
        )

        for param in item["params"]:
            print(
                f"  param: {param.get('name')} "
                f"({param.get('kind')}) = {param.get('value_preview')}"
            )

        for evidence in item["evidence"]:
            print(f"  - {evidence}")

        print("  recommended tests:")
        for test in item["recommended_tests"]:
            print(f"    - {test}")

    print("\n=== IDOR Auto Tests ===")
    for result in idor_auto_tests:
        verdict = result.get("verdict", {})

        print(
            f"[{verdict.get('confidence')}] "
            f"{verdict.get('verdict')} → {result.get('url')}"
        )

        print(f"  reason: {verdict.get('reason')}")

        for check in result.get("checks", []):
            print(
                f"  - {check.get('test')} "
                f"({check.get('param')}) → {check.get('result')}"
            )
            print(f"    meaning: {check.get('meaning')}")

            observed = check.get("observed", {})
            if observed.get("status") is not None:
                print(
                    f"    observed: status={observed.get('status')} "
                    f"length={observed.get('length')}"
                )

    # --verbose argument will provide Path, Multi-step attacks and forms extracted
    if verbose:
        print("\n=== Attack Paths ===")
        for p in paths:
            if p["severity"] != "INFO":
                print(f"[{p['severity']}] {p['entry']} → {p['method']} → {p['target']}")

        print("\n=== Multi-Step Attack Chains ===")
        for p in multi_paths:
            if p["severity"] != "INFO":
                print(f"[{p['severity']}] {' → '.join(p['chain'])}")

        print("\n=== Forms Extracted ===")
        for page in pages:
            if page.get("forms"):
                print(page["url"], page["forms"])

        known_urls = {analyzer.normalize_url(page.get("url", "")) for page in pages}

        print("\n=== Hidden Route Candidates ===")
        for candidate in discovery["candidates"]:
            candidate_url = analyzer.normalize_url(
                candidate.get("resolved_url") or candidate.get("url", "")
            )

            if candidate_url in known_urls:
                continue

            if discovery_analyzer.is_framework_noise(candidate_url):
                continue

            if candidate.get("is_distinct"):
                print(
                    f"[{candidate['confidence']}] {candidate['url']} "
                    f"(score={candidate['evidence_score']})"
                )

        print("\n=== Script Clues ===")
        for script_url in discovery["clues"].get("script_urls", [])[:10]:
            print(script_url)

        print("\n=== Discovery Clues ===")
        for route in discovery["clues"].get("route_clues", [])[:20]:
            print(f"route: {route}")

        for keyword in discovery["clues"].get("keyword_clues", [])[:20]:
            print(f"keyword: {keyword}")

        print("\n=== Interaction Discoveries ===")
        for interaction in discovery["interactions"]:
            print(
                f"[score={interaction['evidence_score']}] "
                f"{interaction['type']} → {interaction['resolved_url']}"
            )

        print("\n=== Form → API Correlations ===")
        for correlation in form_api_correlations:
            if not correlation["matches"]:
                continue

            print(
                f"{correlation['page']} | form action: {correlation['form_action']} | method: {correlation['form_method']}"
            )
            for match in correlation["matches"]:
                print(
                    f"  -> [{match['severity']}][{match['confidence']}] {match['method']} {match['target']}"
                )

    print("\n=== Discoverable Hidden Features ===")
    for item in discovery["discoveries"]:
        print(f"[{item['confidence']}][score={item['evidence_score']}] {item['url']}")
        for evidence in item["evidence"]:
            print(f"  - {evidence}")

    print("\n=== Endpoint Intelligence ===")
    for endpoint in response_analysis["endpoints"]:
        if endpoint["classification"] in ["analytics", "unknown", "not-found"]:
            continue

        print(f"[{endpoint['classification']}] {endpoint['status']} {endpoint['url']}")

        for param in endpoint["params"]:
            if param["kind"] != "generic":
                print(
                    f"  param: {param['name']} "
                    f"({param['kind']}) = {param['value_preview']}"
                )

    print("\n=== Priority Endpoints ===")
    for endpoint in prioritized_endpoints[:10]:
        print(
            f"[score={endpoint['score']}] "
            f"[{endpoint['classification']}] "
            f"{endpoint['status']} "
            f"{endpoint['url']}"
        )

        for reason in endpoint["reasons"]:
            print(f"  - {reason}")

        for param in endpoint["params"]:
            if param["kind"] != "generic":
                print(
                    f"  param: {param['name']} "
                    f"({param['kind']}) = {param['value_preview']}"
                )

    print("\n=== Recommended Manual Tests ===")
    for rec in recommendations[:5]:
        print(f"[score={rec['score']}] [{rec['classification']}] {rec['url']}")

        for test in rec["tests"]:
            print(f"  - {test}")

    print("\n=== Automated Checks ===")
    for result in auto_tests[:5]:
        print(f"[{result['classification']}] {result['url']}")

        for check in result["checks"]:
            print(
                f"  - {check['test']}"
                f"{' (' + check.get('param', '') + ')' if check.get('param') else ''}"
                f" → {check['result']}"
            )

            if check.get("meaning"):
                print(f"    meaning: {check['meaning']}")

            observed = check.get("observed", {})
            if observed.get("status") is not None:
                print(
                    f"    status={observed.get('status')} "
                    f"length={observed.get('length')}"
                )
    print("\n=== Bug Detection Results ===")
    for bug in bug_results:
        print(f"[{bug['severity']}][{bug['confidence']}] {bug['type']} → {bug['url']}")

        for evidence in bug["evidence"]:
            print(f"  - {evidence}")

        observed = bug.get("observed", {})
        if observed.get("status") is not None:
            print(
                f"  observed: status={observed.get('status')} "
                f"length={observed.get('length')}"
            )
    print("\n=== Findings ===")
    for f in findings:
        print(f"[{f.get('severity')}] {f.get('type')} → {f.get('url')}")

    print("\n=== Top Attack Surface ===")
    for url, score in attack_surface[:10]:
        print(f"[{score}] {url}")
    print("\n=== Exploit View ===")
    for item in exploit_view:
        print(
            f"[{item['severity']}][score={item['score']}] "
            f"{item['entry']} → {item['method']} → {item['target']}"
        )
        for reason in item["reasons"]:
            print(f"  - {reason}")
    print("\n=== Risk Summary ===")
    print(f"Grade: {risk_summary['grade']}")
    print(f"Score: {risk_summary['score']}")
    print(f"Findings: {risk_summary['finding_count']}")
    print(f"Attack Paths: {risk_summary['attack_path_count']}")
    print(f"Multi-Step Chains: {risk_summary['multi_step_chain_count']}")
    print(f"Discoveries: {risk_summary['discovery_count']}")
    print(f"Priority Endpoints: {risk_summary['priority_endpoint_count']}")
