# Scope files

Each YAML file describes the authorization boundary for one bug bounty
program. GhostMap consumes these via `--scope-file`:

```
ghostmap www.meesho.com --scope-file scopes/meesho.yaml --idor --idor-test
```

When `--scope-file` is omitted, GhostMap runs in permissive mode (every
URL treated as in scope, all permissions enabled). That mode is fine
for testing on assets you own — for paid programs, always pass a
scope file.

## Schema

```yaml
program: <display name>
platform: hackerone | bugcrowd | intigriti | private | self

in_scope:
  hosts:
    - exact.example.com
    - "*.example.com"          # subdomain wildcard
  url_patterns:                # optional regex allowlist
    - "^https://example\\.com/api/v1"

out_of_scope:
  hosts:
    - admin.example.com
  path_patterns:               # regex matched against URL.path
    - "^/admin"

permissions:
  active_idor_testing: false   # gate for --idor-test mutation
  hidden_route_probing: true   # gate for the route prober
  authenticated_scanning: false

notes: |
  Free-text. Cite the program URL and last-verified date.
```

## Decision logic

A URL passes the gate when:
1. Its host matches an entry in `in_scope.hosts` (exact or wildcard), AND
2. Its host does NOT match any entry in `out_of_scope.hosts`, AND
3. Its path does NOT match any `out_of_scope.path_patterns`.

`url_patterns` provides an alternate path: if a URL matches any of those
regexes, it's allowed even when the host check would have failed.
Use sparingly.

`permissions` gate active behaviors. Setting one to `false` disables
that behavior entirely for the scan, regardless of CLI flags. So
`--idor-test` against a scope with `active_idor_testing: false` still
yields IDOR *candidates* (passive identification) but no mutation.

## Maintenance

Re-read the program page on HackerOne / Bugcrowd / Intigriti before
every scan. Scope changes — assets get added, removed, or moved
between in-scope and out-of-scope. The `notes:` field exists so you
can record when you last verified.
