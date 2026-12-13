# Changelog

All notable changes to n0s1 will be documented here.

## [v1.2.12]

### Changed
- Without an n0s1 API key, a scan calls `/api/v1/auth` again, as it did before v1.2.9, so that it
  is counted as usage. It sends the scan target and the report format, never findings, and the
  backend records the public IP address and its approximate location. `--private` (SDK:
  `private=True`) sends nothing. The call times out after 5 seconds and never fails a scan.
- For scans with `--ai-analysis`, the encrypted secrets and their key are kept for 7 days after the
  scan or its last validation (30 days after the scan at most), so that the credentials can be
  validated again or revoked. They used to be kept for 24 hours, and dropped after the validation
  unless the credential could be revoked. They are still encrypted, each key still works once, and
  by default the secrets stay in your report file. Cancelling the analysis or deleting the scan
  deletes the key. Scans without `--ai-analysis` keep no secrets.

### Added
- `n0s1 analyze --report-uuid <uuid> --validate [FINDING_ID]` tests the credentials of a report
  again, all of them or only some findings, as many times as you want in that time. Use it to check
  that a rotated or revoked credential no longer works. SDK: `validate=True` or a list of finding
  IDs. Needs a backend that supports it.
- MCP: `private` on every scan tool sends nothing to the n0s1 backend, like `--private`.
- `N0S1_SERVER` environment variable: use another n0s1 backend, e.g. a local one in development.

### Security
- A symbolic link in the scanned folder, named like a file n0s1 writes (by default
  `n0s1_report.json`), could make a scan run from that folder overwrite another of your files with
  the report. A repository could bring such a link. Reports and the map file now replace the link
  instead of following it, and the `--debug` log isn't written through a link. If your report file
  is a link on purpose, it becomes a regular file. Thanks to
  [@kta1kri](https://github.com/kta1kri) for reporting this issue.

### Fixed
- A report's new encryption key is sent again after a network or server error. One failed request
  used to lose the report's secrets.
- `analyze` said "not found on backend" for every failed lookup. It now says whether the report is
  missing, the API key was refused, or the server could not be reached, and names the server.

## [v1.2.10]

### Added
- MCP: findings carry their AI analysis verdict once there is one: `id`, `leak_status`,
  `leak_reason`, `rule_result` and `analysis` (a live credential's identity, metadata and
  capabilities). The fields are left out before a verdict, so findings without one are unchanged.
- MCP: `analyze_report` returns `verdicts`, the number of findings per `leak_status`, and its
  message points to `get_scan_findings`.
- MCP: `get_scan_findings` reads the backend's copy of an uploaded scan, or of a UUID the process
  doesn't know, when an API key is available (`n0s1_token` argument, else `N0S1_TOKEN`). Verdicts
  written after the scan used to be missing, and a UUID from before a restart raised an error.
- `SecretScanner.backend_report`: after `analyze()`, the report as the backend stores it.

## [v1.2.9]

### Changed
- Without an n0s1 API key (`N0S1_TOKEN` / `--n0s1-token`), a scan no longer contacts the n0s1
  backend at all (it used to call `/api/v1/auth` and fall back to community mode).
- An API key that is rejected or unreachable now logs a warning (with a `whoami` check command)
  instead of silently switching to community mode.
- `local_scan` skips dependency, build and cache folders by default (`node_modules`, `dist`,
  `__pycache__`, `.venv`, `venv`, `.git/objects`, ...). `--exclude NAME` adds names;
  `--no-default-excludes` scans everything. `.git/config` is still scanned.
- When a revocation is approved from the dashboard and the backend sends it (`sent_by: backend`),
  `analyze` called from MCP says so instead of asking the user to run `n0s1 analyze`.

### Added
- `--max-items N` (and `max_items` in the MCP scan tools): stop after N items on any platform.
  `--limit` stays the page size of each platform request.
- `SecretScanner.mode`, `.uploaded` and `.connection_warning` describe the last scan's outcome;
  `SecretScanner.stop_event` (a `threading.Event`) stops a running scan (`ScanCancelled`).
- `ScanResult` has optional `mode`, `uploaded` and `message` fields, filled by the MCP scan tools,
  so a client can tell the user whether the report reached n0s1 and why not.

### Fixed
- A failed report upload no longer replaces the scan report with `None`: the findings are kept
  locally and a warning says the report wasn't uploaded.

## [v1.2.0]

### Added

#### `n0s1.mcp_tools` — transport-agnostic MCP tool specification (Phase A1.1)

Added a new subpackage `n0s1/mcp_tools/` that exposes 11 tool functions
shared by both the stdio (`n0s1-mcp`) and HTTP+SSE (`n0s1_api_backend`)
transports without duplicating any scan logic.

**New files:**

| File | Purpose |
|---|---|
| `n0s1/mcp_tools/context.py` | `ToolContext` dataclass injected by each transport |
| `n0s1/mcp_tools/schemas.py` | Pydantic v2 response models (`ScanResult`, `Finding`, `Status`, `FindingsPage`, `Usage`, `ScanSummary`, `Severity`) |
| `n0s1/mcp_tools/redaction.py` | `redact_match(raw, kind)` — deterministic non-reversible placeholder generation |
| `n0s1/mcp_tools/usage.py` | `tiktoken`-based token estimation (`estimate_tokens`, `naive_baseline_tokens`, `usage_block`) |
| `n0s1/mcp_tools/tools.py` | All 11 tool functions wrapping `SecretScanner`; in-memory scan state store |
| `n0s1/mcp_tools/__init__.py` | Package; re-exports all public symbols |

**Tool functions:** `scan_jira`, `scan_confluence`, `scan_slack`, `scan_asana`,
`scan_linear`, `scan_zendesk`, `scan_wrike`, `scan_github`, `scan_gitlab`,
`get_scan_status`, `get_scan_findings`.

**Design constraints honoured:**
- No MCP SDK dependency.
- No breaking changes to existing CLI or scanner API.
- Raw secret values are redacted before they leave the tools layer; the
  `sensitive_secret` field from `SecretScanner.report_sensitive_json` is used
  only transiently to produce a redacted placeholder.
- `on_scan_event` callback is fired exactly once per `scan_*` call and zero
  times for the read-only `get_scan_status` / `get_scan_findings` calls.

**New runtime dependencies:** `pydantic>=2`, `tiktoken>=0.7`.

**Tests:** `tests/test_mcp_tools.py` — schema round-trips, redaction safety,
usage math invariants, callback counts, pagination, and severity filtering.

This is Phase A1.1 of the agent-native roadmap described in
`AGENT_PLAN.md` in the `spark1security/n0s1_api_backend` repository.
