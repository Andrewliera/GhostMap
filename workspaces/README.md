# GhostMap Workspaces

A **workspace** is a directory tied to one bug bounty program. It holds
everything for that engagement: the scope file, every scan you've run,
every sanitized report you've drafted, the cross-scan finding registry
that keeps verification IDs stable, and free-form notes.

## Why workspaces

Without a workspace, GhostMap's per-program data lives in three loosely
connected places: a scope file in `scopes/`, scan JSONs in `output/`,
and report markdown wherever you saved it. Verification state lives
inside each scan JSON keyed by `GM-001`-style IDs that are reassigned
every time you re-scan, so verification doesn't survive a fresh scan.

A workspace fixes all three problems by giving each program a dedicated
folder and a stable finding registry that scans reference into.

## Layout

```
workspaces/
  meesho/
    scope.yaml            # canonical scope file for this program
    findings.json         # cross-scan registry with stable IDs
    notes.md              # free-form engagement notes (not parsed)
    scans/
      2026-05-08T15-30-00.json     # raw scan output, sanitized
      2026-05-08T15-30-00.html     # rendered HTML dashboard
    reports/
      F-001_initial_draft.md       # report drafts for individual findings
      F-001_v2.md
    evidence/
      F-001/
        2026-05-08_request.txt     # raw evidence files (NOT in scan JSON)
        2026-05-08_response.txt
```

`scope.yaml` is a copy of the program's scope file (not a symlink — symlinks
break on Windows and across OneDrive sync). When the scope changes upstream
in `scopes/`, you re-run `ghostmap workspace sync-scope <program>` to refresh.

## findings.json — stable cross-scan registry

The core idea: assign each finding a stable ID derived from a content hash,
not from sort position in a particular scan. That means `F-a3f1c8` for an
IDOR on `/api/orders/{id}` stays the same across every re-scan, so
verification state attaches to the actual bug, not to the bucket it
happened to land in this morning.

Schema:

```json
{
  "program": "meesho",
  "platform": "hackerone",
  "created_at": "2026-05-08T15:00:00Z",
  "updated_at": "2026-05-09T11:22:00Z",
  "findings": {
    "F-a3f1c8": {
      "id": "F-a3f1c8",
      "fingerprint": "idor::www.meesho.com::/api/orders/{id}::path_id",
      "first_seen_scan": "2026-05-08T15-30-00",
      "last_seen_scan": "2026-05-09T11-22-00",
      "target": "https://www.meesho.com/api/orders/123",
      "target_normalized": "https://www.meesho.com/api/orders/{id}",
      "type": "idor_candidate",
      "severity": "MEDIUM",
      "source": "idor_results",
      "verification": {
        "status": "testing",
        "updated_at": "2026-05-09T11:22:00Z",
        "notes": [...],
        "evidence_bundles": [...],
        "history": [...]
      }
    }
  }
}
```

`fingerprint` is what we hash to make `id`. Components:

- finding type (`idor_candidate`, `auth_protected_endpoint`, etc.)
- normalized host (lowercased, no port)
- normalized path (UUIDs → `{id}`, numeric IDs → `{id}`)
- the parameter or signal that distinguishes the finding (e.g. `path_id`)

Two findings with the same fingerprint dedupe to the same ID. Two findings
with different fingerprints get different IDs even if they share a target
URL. The hash is short (first 6 hex chars of SHA-1) because uniqueness
within one program is all we need.

## CLI

### Workspace lifecycle

```
ghostmap workspace init <program> [--scope-file scopes/<program>.yaml]
  Create workspaces/<program>/ with copy of scope file.

ghostmap workspace list
  List all workspaces, showing scan count and unresolved findings count.

ghostmap workspace info <program>
  Show workspace summary: scans, findings by status, last scan time.

ghostmap workspace sync-scope <program>
  Refresh workspace scope.yaml from scopes/<program>.yaml.
```

### Scanning into a workspace

```
ghostmap <url> --workspace <program> [other flags]
  Scan results saved to workspaces/<program>/scans/.
  Findings registered in workspaces/<program>/findings.json with stable IDs.
  Scope file auto-loaded from workspaces/<program>/scope.yaml.
```

`--workspace <program>` is a shortcut that implies `--scope-file workspaces/<program>/scope.yaml` and routes outputs into the workspace. Without it, GhostMap behaves the way it does today (scans go to `scans/` at project root, no registry).

### Workflow on a workspace

```
ghostmap workflow --workspace <program> [--scan <scan-id>]
  Generate triage workflow from latest scan in workspace (or named scan).
  Workflow items use stable F-### IDs from findings.json, not GM-### per-scan.

ghostmap verify --workspace <program> --finding F-a3f1c8 --status testing
  Update verification on the workspace registry, not on a single scan JSON.

ghostmap evidence --workspace <program> --finding F-a3f1c8 ...
  Same. Evidence bundles attach to the registry entry.
  Raw evidence files live in workspaces/<program>/evidence/F-a3f1c8/.

ghostmap report --workspace <program> --finding F-a3f1c8
  Reads from workspace registry, includes verification + evidence,
  writes to workspaces/<program>/reports/.
```

### Backwards compatibility

All existing CLI patterns keep working. A scan with no `--workspace` flag
behaves as before — outputs go to `scans/` at the project root, no
registry, `GM-###` IDs assigned per-scan. The workspace flow is opt-in
on a per-program basis, so existing scripts and habits don't break.

## What the workspace doesn't try to do

- It's not a project manager. No assignees, no due dates, no tagging.
- It doesn't sync to anything (no git, no cloud). Just files on disk.
- It doesn't enforce anything beyond what the scope file already enforces.
- It doesn't replace `scopes/` — that directory is the source of truth for
  scope files; workspaces are derived from them.

## Migration from existing flow

Existing scan JSONs in `output/` (now `scans/`) keep working with all
non-workspace commands. To migrate a program into a workspace:

```
ghostmap workspace init meesho --scope-file scopes/meesho.yaml
ghostmap workspace import meesho scans/www.meesho.com_*.json
```

Import re-keys verification state from `GM-###` to stable `F-######`.
