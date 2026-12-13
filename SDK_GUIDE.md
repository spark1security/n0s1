# n0s1 SDK Guide

Complete guide for using n0s1 as a Python SDK/library in your applications.

## Table of Contents
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Core Concepts](#core-concepts)
- [SecretScanner Class](#secretscanner-class)
- [Platform-Specific Examples](#platform-specific-examples)
- [Advanced Usage](#advanced-usage)
- [MCP Tools Package](#mcp-tools-package)
- [API Reference](#api-reference)

## Installation

```bash
pip install n0s1
```

Or install from source:
```bash
git clone https://github.com/spark1security/n0s1.git
cd n0s1
pip install -r requirements.txt
```

## Quick Start

### Basic Example - Scan Jira

```python
try:
    import scanner
except:
    import n0s1.scanner as scanner

# Create scanner instance
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-jira-api-token",
    debug=True
)

# Run the scan
result = scanner_instance.scan()

# Process results
print(f"Scan complete. Found {len(result.get('findings', {}))} potential secrets")
```

## Core Concepts

### 1. Import Pattern

The SDK uses a try/except pattern for imports to work both as a standalone module and as an installed package:

```python
try:
    import scanner
except:
    import n0s1.scanner as scanner
```

### 2. Scanner Lifecycle

1. **Create** - Instantiate `SecretScanner` with configuration
2. **Configure** (optional) - Use `set()` method to update settings
3. **Scan** - Call `scan()` method to execute
4. **Results** - Access findings via return value or `get_report()`

### 3. Target Platforms

The `target` parameter specifies which platform to scan:
- `local_scan` - Local filesystem
- `slack_scan` - Slack workspace
- `asana_scan` - Asana tasks
- `zendesk_scan` - Zendesk tickets
- `github_scan` - GitHub repositories
- `gitlab_scan` - GitLab repositories
- `wrike_scan` - Wrike tasks
- `linear_scan` - Linear issues
- `jira_scan` - Jira tickets
- `confluence_scan` - Confluence pages

## SecretScanner Class

### Constructor

```python
scanner.SecretScanner(
    # Required
    target=None,                    # Platform to scan (e.g., "jira_scan")
    
    # Platform-specific credentials
    api_key=None,                   # API token/key
    server=None,                    # Server URL (Jira, Confluence, etc.)
    email=None,                     # User email (Jira, Confluence, Zendesk)
    owner=None,                     # GitHub/GitLab owner/org
    repo=None,                      # Repository name
    branch=None,                    # Branch name
    scan_path=None,                 # Local filesystem path
    
    # Configuration files
    regex_file=None,                # Custom regex patterns file
    config_file=None,               # Configuration YAML file
    
    # Reporting
    report_file=None,               # Output file path
    report_format="n0s1",           # Format: "n0s1", "sarif", "gitlab"
    
    # Scanning behavior
    post_comment=False,             # Auto-post warning comments
    skip_comment=False,             # Skip scanning comments
    show_matched_secret_on_logs=False,  # Show actual secrets in reports and logs
    ai_analysis=False,              # Enable AI secret leak analysis
    private=False,                  # True: send nothing to the n0s1 backend, not even usage data
    debug=False,                    # Enable debug mode
    
    # Customization
    secret_manager=None,            # Suggested secret manager name
    contact_help=None,              # Help contact info
    label=None,                     # Bot identifier label
    
    # Network & Performance
    timeout=None,                   # HTTP timeout in seconds
    limit=None,                     # Page limit per request
    insecure=False,                 # Ignore SSL verification
    
    # Scope
    map=None,                       # Mapping depth level
    map_file=None,                  # Map file path
    scope=None,                     # Search query/scope
    max_items=None,                 # int: stop after this many items (tickets, pages, files...); None = no cap

    # local_scan: what to skip
    exclude=None,                   # list[str]: extra file/folder names to skip
    default_excludes=True,          # bool: False also scans node_modules, dist, .git/objects, ...

    # Git (local_scan, github_scan, gitlab_scan)
    git_branches=False,             # bool, local_scan: also scan the latest commit of every branch
    git_history=False,              # bool: also scan every older file version in git history
                                    #   (local_scan: implies git_branches; github/gitlab: needs clone=True)
    clone=False,                    # bool, github/gitlab: scan a temporary clone instead of the API

    # AI analysis
    report_uuid=None,               # str: UUID to assign to the scan report; also used by analyze() to identify a previously uploaded report
    n0s1_token=None,                # str: n0s1 API key; overrides N0S1_TOKEN env var
    wait=None,                      # int: minutes to block waiting for AI analysis (scan + --ai-analysis)
    allow_secret_upload=False,      # bool: upload encrypted secrets to n0s1 backend (default: False)
    revoke=None,                    # str | list[str]: finding IDs whose live credential analyze() approves revoking
    confirm_revoke=False,           # bool: confirm the revocations in `revoke`; without it only the warning is logged
    validate=None,                  # bool | str | list[str]: analyze() tests the credentials again: True = all, or only these finding IDs
    cancel=False,                   # bool: analyze() cancels the report's AI analysis instead of advancing it
    run_revocations=True,           # bool: False = analyze() never sends an approved revocation (used by MCP)
)
```

### Methods

#### `scan()`
Execute the scan and return results.

```python
result = scanner_instance.scan()
# Returns: dict with findings, metadata, and scan info
```

#### `set(**kwargs)`
Update scanner configuration after instantiation.

```python
scanner_instance.set(
    debug=True,
    report_format="sarif",
    scope="jql:project = SEC"
)
```

#### `get_report()`
Get the current scan report.

```python
report = scanner_instance.get_report()
```

#### `set_logging_function(func)`
Set a custom logging function.

```python
def custom_logger(message, level):
    print(f"[{level}] {message}")

scanner_instance.set_logging_function(custom_logger)
```

#### `get_config()`
Get the current configuration.

```python
config = scanner_instance.get_config()
```

#### `get_scope_config()`
Get the scope configuration.

```python
scope_config = scanner_instance.get_scope_config()
```

#### `analyze()`
Submit a scan report for async AI analysis, or advance an in-progress analysis. Requires a valid n0s1 API key set via `n0s1_token` or the `N0S1_TOKEN` environment variable.

```python
# Submit by UUID (report already uploaded)
scanner_instance = scanner.SecretScanner(
    report_uuid="abc-123",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
status = scanner_instance.analyze()

# Submit by local report file
scanner_instance = scanner.SecretScanner(
    report_file="n0s1_report.json",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
status = scanner_instance.analyze()
```

`analyze()` returns a status string:

| Return value | Meaning |
|---|---|
| `"complete"` | Analysis finished |
| `"submitted"` | First submission accepted; backend is queuing |
| `"pending"` / `"pending_step1_batch"` / `"pending_verdict"` / `"pending_step4_batch"` | Backend still processing — call again later |
| `"failed"` | Unrecoverable AI analysis failure |
| `"expired"` | The backend gave up waiting for `analyze` to run the validation step (7 days by default). Run a new scan to validate the credentials |
| `"cancelled"` | The AI analysis was cancelled (from the dashboard or with `cancel=True`). Verdicts computed before the cancel are kept |
| `"cancel_ok"` | Only with `cancel=True`: the analysis is now cancelled (or already was) |
| `"revocation_pending"` | Only with `run_revocations=False`: a revocation is approved for the report, so the validation step didn't run and nothing was sent |
| `"error"` | Misconfiguration or HTTP error, or no finding could be validated because the one-time report key was already used or expired (run a new scan) |
| `"skipped"` | Nothing to advance: the report was uploaded without AI analysis (it can't be added later; run a new scan with `ai_analysis=True`), or the backend is in a state this client doesn't know |

Re-call on any pending status until `"complete"` is returned.

Every call rewrites `report_file` (atomically) with the backend's current view: `n0s1_tasks` for the report and `ai_report`, `leak_status` and `leak_reason` for each finding. Data that exists only locally is kept and plaintext secrets are never written. When `report_file` exists it is loaded even if `report_uuid` is also given (and ignored if its `uuid` belongs to another report). Without `allow_secret_upload` the encrypted secrets live only in that file, so pass both `report_uuid` and `report_file`.

**Validating credentials again.** After you rotate or revoke a credential, test it again to check that the leaked one no longer works. `validate=True` tests every credential in the report; a finding ID or a list of them tests only those, and the others keep their verdict.

```python
analyzer = scanner.SecretScanner(
    report_uuid="abc-123",
    report_file="n0s1_report.json",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
analyzer.set(validate=["<finding-id>"])  # or validate=True
status = analyzer.analyze_blocking(wait_minutes=30)
```

You can do this as many times as you want, until 7 days after the scan or its last validation (30 days after the scan at most). `analyze()` returns `"error"` if the credentials can't be tested again, or if `validate` is an empty list or ID: that tests nothing. If you don't use `analyze_blocking()`, keep calling `analyze()` on the same object, or on a new one **without** `validate`, until it returns `"complete"`: a new object with `validate` tests a finished report once more. `validate` can't be combined with `revoke` or `cancel`, and needs an n0s1 backend that supports it.

**Revoking a live credential.** When the analysis finds a credential that still works and its rule supports revocation, approve it by finding ID. Revocation is permanent. Without `confirm_revoke=True`, `analyze()` only logs the warning, approves nothing and returns `"error"`.

```python
analyzer = scanner.SecretScanner(
    report_uuid="abc-123",
    report_file="n0s1_report.json",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
analyzer.set(revoke=["<finding-id>"], confirm_revoke=True)
status = analyzer.analyze()  # approves, then runs the revocation on this or the next call
```

**Cancelling the AI analysis.** With `cancel=True`, `analyze()` stops the report's AI analysis on the backend and does nothing else: it returns `"cancel_ok"`, or `"error"` if the backend refused (for example, the analysis already finished, or a revocation is queued or running). Verdicts computed before the cancel are kept; the credentials the backend stored for the report are deleted. `cancel` can't be combined with `revoke` or `validate`.

```python
analyzer.set(cancel=True)
status = analyzer.analyze()  # "cancel_ok"
```

#### `analyze_blocking(wait_minutes, poll_interval=30)`
Convenience wrapper around `analyze()` that polls internally until a terminal state or timeout. Useful in scripts and pipelines that cannot implement their own retry loop. It waits as long as the backend suggests between calls (minimum 5 seconds) and keeps polling while the backend reports the analysis as queued or running; `poll_interval` is used only with older backends that don't publish that information.

```python
analyzer = scanner.SecretScanner(
    report_uuid="abc-123",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
status = analyzer.analyze_blocking(wait_minutes=10)
if status == "complete":
    print("Done!")
elif status == "timeout":
    print("Still pending after 10 min — try again later")
else:
    print(f"Error: {status}")
```

`analyze_blocking()` returns the same status strings as `analyze()`, plus `"timeout"` when `wait_minutes` elapses without reaching a terminal state. It logs remaining time before each retry.

## Platform-Specific Examples

### Local Filesystem Scan

```python
scanner_instance = scanner.SecretScanner(
    target="local_scan",
    scan_path="/path/to/project",
    report_file="local_scan_results.json",
    debug=True,
    private=True
)
result = scanner_instance.scan()

# Also scan every branch of the git repositories under the path, then every older
# file version in their history (git_history implies git_branches)
scanner_instance = scanner.SecretScanner(
    target="local_scan",
    scan_path="/path/to/project",
    exclude=["fixtures", "build"],
    git_history=True,
)
result = scanner_instance.scan()
```

Findings from git use `<repo>@<branch>:<file>#L<line>` as their `url` (`<repo>@<commit>:<file>#L<line>`
for a version only in the history) and carry `details.git` (see [Report Structure](#report-structure)).
Git is read with the `git` program when installed, else with the bundled `dulwich` library.

### Slack Scan

```python
scanner_instance = scanner.SecretScanner(
    target="slack_scan",
    api_key="xoxb-your-slack-token",
    report_format="sarif"
)
result = scanner_instance.scan()
```

### Asana Scan

```python
scanner_instance = scanner.SecretScanner(
    target="asana_scan",
    api_key="1/1234567890abcdef",
    debug=True
)
result = scanner_instance.scan()
```

### Zendesk Scan

```python
scanner_instance = scanner.SecretScanner(
    target="zendesk_scan",
    server="mycompany",  # subdomain
    email="admin@company.com",
    api_key="your-zendesk-api-key"
)
result = scanner_instance.scan()
```

### GitHub Scan

```python
# Scan specific repository
scanner_instance = scanner.SecretScanner(
    target="github_scan",
    owner="myorg",
    repo="myrepo",
    branch="main",  # optional
    api_key="ghp_xxxxxxxxxxxx"
)
result = scanner_instance.scan()

# Scan all accessible repos with scope
scanner_instance = scanner.SecretScanner(
    target="github_scan",
    api_key="ghp_xxxxxxxxxxxx",
    scope="search:org:myorg action in:name"
)
result = scanner_instance.scan()

# Scan every branch, and every older file version, from a temporary clone instead of the API
scanner_instance = scanner.SecretScanner(
    target="github_scan",
    owner="myorg",
    repo="myrepo",
    api_key="ghp_xxxxxxxxxxxx",
    clone=True,
    git_history=True,  # optional; needs clone=True
)
result = scanner_instance.scan()
```

With `clone=True` the repository is cloned into a temporary folder and deleted after the scan; the
token is sent in an HTTP header, never in the clone URL. A finding's `url` is the permalink of the
commit and line (`https://github.com/myorg/myrepo/blob/<sha>/<path>#L<line>`). Its ID stays the
same as in API mode, so findings don't change ID when you switch. `scan()` raises `ValueError`
for `git_history=True` without `clone=True`, before connecting anywhere.

### GitLab Scan

```python
# Scan GitLab.com
scanner_instance = scanner.SecretScanner(
    target="gitlab_scan",
    server="https://gitlab.com",
    owner="mygroup",
    repo="myproject",
    api_key="glpat-xxxxxxxxxxxx"
)
result = scanner_instance.scan()

# From a temporary clone, as for GitHub (clone=True, optionally git_history=True)
scanner_instance = scanner.SecretScanner(
    target="gitlab_scan",
    owner="mygroup",
    repo="myproject",
    api_key="glpat-xxxxxxxxxxxx",
    clone=True,
)
result = scanner_instance.scan()

# Scan self-hosted GitLab
scanner_instance = scanner.SecretScanner(
    target="gitlab_scan",
    server="https://gitlab.mycompany.com",
    api_key="glpat-xxxxxxxxxxxx"
)
result = scanner_instance.scan()
```

### Wrike Scan

```python
scanner_instance = scanner.SecretScanner(
    target="wrike_scan",
    api_key="your-wrike-permanent-token"
)
result = scanner_instance.scan()
```

### Linear Scan

```python
scanner_instance = scanner.SecretScanner(
    target="linear_scan",
    api_key="lin_api_xxxxxxxxxxxx"
)
result = scanner_instance.scan()
```

### Jira Scan

```python
# Basic scan
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="ATATT3xFfGF0xxxxxxxxxxxx",
    report_format="sarif"
)
result = scanner_instance.scan()

# Scan with JQL scope
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="ATATT3xFfGF0xxxxxxxxxxxx",
    scope="jql:project = SEC AND status = Open"
)
result = scanner_instance.scan()
```

### Confluence Scan

```python
# Basic scan
scanner_instance = scanner.SecretScanner(
    target="confluence_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="ATATT3xFfGF0xxxxxxxxxxxx",
    report_format="sarif"
)
result = scanner_instance.scan()

# Scan specific space
scanner_instance = scanner.SecretScanner(
    target="confluence_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="ATATT3xFfGF0xxxxxxxxxxxx",
    scope="cql:space=SEC and type=page"
)
result = scanner_instance.scan()
```

## Advanced Usage

### Reducing False Positives with the Global Allowlist

The regex configuration file (`regex.yaml`) contains a top-level `allowlist` section that suppresses findings across **all** detection rules. This is the right place to add exclusions that apply project-wide — rather than duplicating them inside every individual rule.

The three sub-keys and how they are applied:

| Key | Checked against | Suppresses when |
|---|---|---|
| `regexes` | The full text of the field being scanned | Any pattern matches |
| `stopwords` | The matched secret string only | Any stopword is a substring (case-insensitive) |
| `paths` | The file path or URL being scanned | Any pattern matches |

**Example — custom `my-regex.yaml` with project-specific exclusions:**

```yaml
# my-regex.yaml — copy regex.yaml and add your exclusions here

allowlist:
  regexes:
    # Suppress placeholder / template values
    - (?i)^x{3,}$               # xxxxx, XXXXX, …
    - (?i)^changeme$
    - (?i)^your[_-].*here$
    - '^\$\{\{[ \t]*secrets\.[A-Za-z]\w+[ \t]*}}$'  # GitHub Actions refs
  stopwords:
    - placeholder
    - example_token
  paths:
    - '(?:^|/)node_modules(?:/.*)?$'
    - '(?:^|/)vendor(?:/.*)?$'

rules:
  # ... rest of detection rules unchanged ...
```

Pass the file via `regex_file`:

```python
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key=os.getenv("JIRA_TOKEN"),
    regex_file="./my-regex.yaml"
)
result = scanner_instance.scan()
```

You can also call the low-level matching API directly to verify that an allowlist entry works before running a full scan:

```python
import n0s1.scanner as scanner
import yaml

with open("my-regex.yaml") as f:
    regex_config = yaml.safe_load(f)

# Every secret in the text, one dict per secret (empty list when nothing matches)
results = scanner.scan_text_all(regex_config, "changeme")
print("suppressed:", results == [])

for r in scanner.scan_text_all(regex_config, "token: glpat-..."):
    print(r["matched_regex_config"]["id"], r["line_number"], r["sanitized_secret"])
```

Each result has `matched_regex_config` (the rule), `secret`, `sanitized_secret` (a short window around the secret with every secret replaced by `<REDACTED>`), `mocked_secret` (the text with every secret replaced by its rule's `example`), `snippet_text`, `line_number` and `encoding` (see [Encoded Secrets](#encoded-secrets-and-custom-decoders); empty for a plain match). `scan_text(regex_config, text)` returns `(matched, result)` for the first secret only.

### Custom Regex Patterns

Custom regex files use the same format as the default `regex.yaml`: a `rules` list with `id`, `regex` and, recommended, `description` and `example` (a fake value the rule matches; it replaces the real secret in the masked text sent for AI analysis). See [Using Custom Regex Patterns](USER_MANUAL.md#using-custom-regex-patterns) for every key.

```python
# custom_patterns.yaml
# rules:
#   - id: company-api-key
#     description: Company API key
#     regex: COMP-[A-Z0-9]{32}
#     example: COMP-0123456789ABCDEFGHIJKLMNOPQRSTUV

scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-token",
    regex_file="./custom_patterns.yaml"
)
result = scanner_instance.scan()
```

### Encoded Secrets and Custom Decoders

Every scan also looks inside encoded content: a secret behind base64, URL encoding
(`%67%6c%70...`), HTML entities (`&#103;&#108;...`), escaped Unicode (`\u0067\u006c...`) or UTF-16
is found, even when encoded several times over (up to 10 levels). Nothing to turn on. For such a
finding:
- `secret` is the decoded value, and `encoding` (in the report: `details.encoding`) lists the
  encodings that hid it, outermost first, e.g. `["base64", "base64"]`;
- `sanitized_secret` ends with `[decoded base64 > base64: ...<REDACTED>...]`, the decoded context;
- `mocked_secret` re-encodes the rule's `example` the same way, so the masked text keeps its shape.

Decoders live in `n0s1.decoders`. To add an encoding, subclass `Decoder` with a `name`, a `pattern`
matching candidate blobs, `decode` (text, or bytes that the UTF-8/UTF-16 charsets turn into text;
`None` when the blob isn't valid) and `encode` (its inverse, used for `mocked_secret`), then register it:

```python
import re
import n0s1.scanner as scanner
from n0s1 import decoders

class HexDecoder(decoders.Decoder):
    name = "hex"
    pattern = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")

    def decode(self, encoded):
        try:
            return bytes.fromhex(encoded)
        except ValueError:
            return None

    def encode(self, value):
        return (value.encode("utf-8") if isinstance(value, str) else value).hex()

decoders.register_decoder(HexDecoder())   # every scan in this process now decodes hex too

for r in scanner.scan_text_all(regex_config, "key: 676c7061742d..."):
    print(r["matched_regex_config"]["id"], r["encoding"])   # gitlab-pat ['hex']
```

`decoders.get_decoders()` lists the active decoders and `decoders.set_decoders([...])` replaces them
(`set_decoders([])` turns decoding off). `register_charset` / `set_charsets` do the same for the
charsets used to read decoded bytes.

### Custom Logging

```python
import logging

def custom_logger(message, level=logging.INFO):
    """Custom logging function"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    level_name = logging.getLevelName(level)
    print(f"[{timestamp}] [{level_name}] {message}")

    # Also write to file
    with open("scan.log", "a") as f:
        f.write(f"[{timestamp}] [{level_name}] {message}\n")

scanner_instance = scanner.SecretScanner(
    target="slack_scan",
    api_key="xoxb-your-token"
)
scanner_instance.set_logging_function(custom_logger)
result = scanner_instance.scan()
```

### Dynamic Configuration

```python
# Create scanner with minimal config
scanner_instance = scanner.SecretScanner(target="jira_scan")

# Configure dynamically
scanner_instance.set(
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-token",
    debug=True,
    report_format="sarif",
    scope="jql:project = SEC"
)

# Run scan
result = scanner_instance.scan()
```

### Processing Results

```python
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-token"
)

result = scanner_instance.scan()

# Access scan metadata
tool_info = result.get("tool", {})
print(f"Scanner: {tool_info.get('name')} v{tool_info.get('version')}")

scan_date = result.get("scan_date", {})
print(f"Scan date: {scan_date.get('date_utc')}")

# Process findings: one finding per secret (a field holding several secrets yields several findings)
findings = result.get("findings", {})
print(f"Total findings: {len(findings)}")

for finding_id, finding in findings.items():
    details = finding.get("details", {})
    rule_id = details.get("matched_regex_config", {}).get("id")
    field = details.get("ticket_field")
    print(f"Found {rule_id} in {finding['url']} ({field}): {finding['secret']}")
```

### Auto-Comment on Findings

```python
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-token",
    post_comment=True,
    label="security-bot-v1",
    secret_manager="HashiCorp Vault",
    contact_help="Contact security@company.com for assistance"
)

result = scanner_instance.scan()
# Posts one warning comment per scanned field with secrets, listing every secret found in it
```

### Scoped Scanning with Map Files

```python
# Create map file (scope_map.json)
# {
#  "projects": {
#   "AS": {},
#   "DLP": {},
#   "GTMS": {},
#   "IT": {},
#   "ITSAMPLE": {},
#   "MAR": {}
#  }
# }


scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server="https://yourcompany.atlassian.net",
    email="your-email@company.com",
    api_key="your-token",
    map_file="./scope_map.json",
    scope="1/2"  # Scan first half of map
)

result = scanner_instance.scan()
```

### Multiple Platform Scanning

```python
def scan_platform(target, **kwargs):
    """Generic platform scanner"""
    scanner_instance = scanner.SecretScanner(target=target, **kwargs)
    result = scanner_instance.scan()
    return result

# Scan multiple platforms
platforms = [
    ("jira_scan", {
        "server": "https://company.atlassian.net",
        "email": "user@company.com",
        "api_key": os.getenv("JIRA_TOKEN")
    }),
    ("confluence_scan", {
        "server": "https://company.atlassian.net",
        "email": "user@company.com",
        "api_key": os.getenv("JIRA_TOKEN")
    }),
    ("slack_scan", {
        "api_key": os.getenv("SLACK_TOKEN")
    }),
    ("github_scan", {
        "owner": "myorg",
        "api_key": os.getenv("GITHUB_TOKEN")
    })
]

all_results = {}
for platform_name, config in platforms:
    print(f"Scanning {platform_name}...")
    try:
        result = scan_platform(platform_name, **config)
        all_results[platform_name] = result
        findings_count = len(result.get("findings", {}))
        print(f"  Found {findings_count} potential secrets")
    except Exception as e:
        print(f"  Error: {e}")

# Consolidate results
total_findings = sum(len(r.get("findings", {})) for r in all_results.values())
print(f"\nTotal findings across all platforms: {total_findings}")
```

### AI Analysis

AI analysis validates discovered credentials by testing them against their target services. It is **async** — the scan uploads the report, the backend generates request templates, the client executes them with real credentials, and the backend writes verdicts.

**Workflow A: scan with `--ai-analysis` flag, then analyze (blocking)**

```python
import os

n0s1_token = os.getenv("N0S1_TOKEN")

# Step 1: scan and queue analysis
scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server=os.getenv("JIRA_SERVER"),
    email=os.getenv("JIRA_EMAIL"),
    api_key=os.getenv("JIRA_TOKEN"),
    n0s1_token=n0s1_token,
    ai_analysis=True,
    report_file="report.json",
)
result = scanner_instance.scan()
report_uuid = result.get("uuid")

# Step 2: wait for completion (polls at the backend's pace, up to 10 minutes)
analyzer = scanner.SecretScanner(
    report_uuid=report_uuid,
    report_file="report.json",
    n0s1_token=n0s1_token,
)
status = analyzer.analyze_blocking(wait_minutes=10)
if status != "complete":
    raise RuntimeError(f"AI analysis did not complete: {status}")
```

**Workflow A (manual retry): advance one step at a time**

```python
analyzer = scanner.SecretScanner(
    report_uuid=report_uuid,
    report_file="report.json",
    n0s1_token=n0s1_token,
)
status = analyzer.analyze()
# status is "pending*" / "submitted" → call again later
# status is "complete"             → done
# status is "error" / "failed"    → raise or handle
```

**Workflow B: analyze an existing report file**

```python
scanner_instance = scanner.SecretScanner(
    report_file="report.json",
    n0s1_token=os.getenv("N0S1_TOKEN"),
)
status = scanner_instance.analyze_blocking(wait_minutes=5)
# Logs the assigned UUID; blocks until complete or timeout
```

### Error Handling

```python
import logging

try:
    scanner_instance = scanner.SecretScanner(
        target="jira_scan",
        server="https://yourcompany.atlassian.net",
        email="your-email@company.com",
        api_key="your-token",
        timeout=60,
        debug=True
    )

    result = scanner_instance.scan()

    if result:
        print(f"Scan successful: {len(result.get('findings', {}))} findings")
    else:
        print("Scan completed with no results")

except ValueError as e:
    print(f"Configuration error: {e}")
except ConnectionError as e:
    print(f"Network error: {e}")
except Exception as e:
    print(f"Unexpected error: {e}")
    logging.exception("Full traceback:")
```

## MCP Tools Package

`n0s1.mcp_tools` is a transport-agnostic Python library that wraps `SecretScanner` with structured Pydantic response schemas. It is the implementation layer behind the `n0s1-mcp` stdio server, and can be embedded directly in any custom MCP transport without importing stdio or HTTP modules.

### Installation

`n0s1.mcp_tools` is included with the standard `n0s1` package:

```bash
pip install n0s1
```

Token-usage estimation requires `tiktoken` (optional — falls back to a word-count heuristic if absent):

```bash
pip install n0s1 tiktoken
```

### Basic usage

```python
from n0s1.mcp_tools import scan_jira, get_scan_findings, ToolContext

ctx = ToolContext()  # runner="DOCKER" by default
result = scan_jira(workspace_url="https://myco.atlassian.net", project_key="SEC", ctx=ctx)

print(result.status)                     # "complete" | "failed"
print(result.summary.total_findings)     # int
for finding in result.findings:
    print(finding.type, finding.redacted_match)
```

### Available tool functions

| Function | Required args | Reads credentials from |
|---|---|---|
| `scan_jira` | `workspace_url` | `JIRA_TOKEN`, `JIRA_EMAIL` |
| `scan_confluence` | `workspace_url` | `JIRA_TOKEN`, `JIRA_EMAIL` |
| `scan_github` | `repo` (`"owner/repo"` or `"owner"`) | `GITHUB_TOKEN` |
| `scan_gitlab` | `repo` (`"group/project"` or `"group"`) | `GITLAB_TOKEN` |
| `scan_slack` | _(none)_ | `SLACK_TOKEN` |
| `scan_asana` | _(none)_ | `ASANA_TOKEN` |
| `scan_wrike` | _(none)_ | `WRIKE_TOKEN` |
| `scan_linear` | _(none)_ | `LINEAR_TOKEN` |
| `scan_zendesk` | `workspace_url` | `ZENDESK_TOKEN`, `ZENDESK_EMAIL` |
| `get_scan_status` | `report_uuid` | _(optional)_ `N0S1_TOKEN`, or the `n0s1_token` keyword: for a completed scan or one this process didn't start, the backend is asked so `ai_analysis_status` is current |
| `get_scan_findings` | `report_uuid` | _(none)_ |

All `scan_*` functions accept `api_key` / `email` as keyword overrides. Every function also takes `ctx: ToolContext` as a required keyword argument.

### ToolContext

`ToolContext` is a dataclass injected by the transport layer. For standalone use, the defaults are sufficient:

```python
from n0s1.mcp_tools import ToolContext

ctx = ToolContext(
    user_id=None,           # SaaS user id (unused in local/stdio transport)
    token_id=None,          # API token row id (unused in local/stdio transport)
    runner="DOCKER",        # execution environment
    on_scan_event=None,     # optional callback fired after each scan_* call
)
```

The `on_scan_event` callback receives a dict with `report_uuid`, `tool_name`, `tokens_in_estimate`, `tokens_out_actual`, and `tokens_saved_estimate`.

### Response schemas

Every `scan_*` call returns a `ScanResult`:

```python
from n0s1.mcp_tools.schemas import ScanResult, Finding, ScanSummary, Usage, Severity

result: ScanResult
result.report_uuid          # str — use with get_scan_status / get_scan_findings
result.status               # "pending" | "running" | "complete" | "failed"
result.summary.total_findings   # int
result.summary.by_severity      # Dict[Severity, int]
result.summary.by_type          # Dict[str, int]
result.findings             # List[Finding] | None
result.usage.tokens_saved_estimate  # int
result.usage.savings_pct    # float
```

`scan_github` and `scan_gitlab` also take `clone=True` (scan a temporary clone of every branch
instead of the API) and, with it, `git_history=True` (also every older file version).
`git_history` without `clone` returns a `failed` result.

Each `Finding`:

```python
finding.file            # str — URL or path where the secret was found
finding.line            # int | None — line number if available
finding.type            # str — regex rule id (e.g. "aws-access-key")
finding.severity        # Severity enum: info | low | medium | high | critical
finding.redacted_match  # str — e.g. "AKIA****MPLE" or "<REDACTED:kind>"
finding.branches        # list[str] — findings read from git only: the branches holding the file version
finding.history         # True — only for a version no branch holds anymore (git_history)
```

Once AI analysis has judged a finding, it also carries its verdict (these fields are left out
before that):

```python
finding.id           # str — the finding's id in the report
finding.leak_status  # "live valid credential" | "credential not valid" | "unable to validate" | "error testing"
finding.leak_reason  # str — why
finding.rule_result  # rule path only: "valid" | "invalid" | "revoked" | "needs_validation" | "unknown"
finding.analysis     # live credential only: {"identity": {...}, "metadata": {...}, "capabilities": {...}}
```

`analyze_report` returns `verdicts`, the number of findings per `leak_status` ("not validated" for
findings without one), once there are any. For a scan uploaded to the backend, or a UUID the process
doesn't know, `get_scan_findings` reads the backend's copy when an API key is available (`n0s1_token`,
else `N0S1_TOKEN`), so verdicts written after the scan are included.

`get_scan_findings` returns a `FindingsPage` with pagination:

```python
page = get_scan_findings(result.report_uuid, ctx=ctx)
page.findings       # List[Finding] — up to 50 per page
page.next_cursor    # str | None — pass as page= for the next page
page.total          # int — total across all pages

# Iterate all pages
cursor = None
while True:
    page = get_scan_findings(result.report_uuid, page=cursor, ctx=ctx)
    for finding in page.findings:
        print(finding.type, finding.redacted_match)
    if page.next_cursor is None:
        break
    cursor = page.next_cursor
```

Filter by severity:

```python
from n0s1.mcp_tools.schemas import Severity

page = get_scan_findings(result.report_uuid, severity=Severity.high, ctx=ctx)
```

### Redaction

Secret values are never stored in `Finding` objects. The `redact_match` helper is exposed for transport-layer use:

```python
from n0s1.mcp_tools.redaction import redact_match

redact_match("AKIAIOSFODNN7EXAMPLE", "aws-access-key")  # "AKIA****MPLE"
redact_match("-----BEGIN RSA PRIVATE KEY-----", "rsa-key")  # "<REDACTED:rsa-key>"
```

Rules: alphanumeric strings ≥ 16 characters show first 4 + `****` + last 4; everything else becomes `<REDACTED:kind>`.

### Submodule reference

| Submodule | Contents |
|---|---|
| `n0s1.mcp_tools.tools` | 11 tool functions |
| `n0s1.mcp_tools.schemas` | Pydantic models: `ScanResult`, `Finding`, `FindingsPage`, `ScanSummary`, `Status`, `AnalysisStatus`, `Usage`, `Severity` |
| `n0s1.mcp_tools.context` | `ToolContext` dataclass |
| `n0s1.mcp_tools.redaction` | `redact_match(raw, kind)` |
| `n0s1.mcp_tools.usage` | `usage_block(input_data, output_payload)`, `estimate_tokens(text)` |

---

## API Reference

### Report Structure

The `scan()` method returns a dictionary with the following structure:

```python
{
    "tool": {
        "name": "n0s1",
        "version": "1.2.8",
        "author": "Spark 1 Security"
    },
    "scan_date": {
        "timestamp": 1234567890.123,
        "date_utc": "2024-01-15T10:30:00"
    },
    "regex_config": {
        # Regex patterns used for scanning
    },
    "uuid": "3f8a1b2c-...",           # report UUID (Professional mode)
    "raw_chars_scanned": 123456,
    "findings": {
        "<finding_id>": {             # one entry per secret
            "id": "<finding_id>",
            "url": "https://.../PROJ-123",   # "#L<line>" appended for GitHub, GitLab and local files
            "secret": "...<REDACTED>...",    # redacted context; the raw snippet only with show_matched_secret_on_logs
            "mocked_secret": "...",          # text with every secret replaced by its rule's example
            "details": {
                "matched_regex_config": {"id": "aws-access-token", "description": "...", "regex": "..."},
                "platform": "Jira",
                "ticket_field": "description",
                # Only when the secret was found decoded, outermost encoding first:
                "encoding": ["base64", "base64"],
                # Only for findings read from git (git_branches, git_history, clone):
                "git": {
                    "branches": ["main", "feature"],  # branches holding this file version
                    "path": "src/settings.py",
                    "commit": "<sha>",
                    "blob": "<blob sha>",
                    "history": True                   # only for versions no branch holds anymore
                }
            },
            # Added by AI analysis (server-owned, kept in sync by analyze()):
            "ai_report": {"verdict": {"leak_status": "...", "leak_reason": "..."}, ...}
        }
    },
    # Added by AI analysis:
    "n0s1_tasks": {...}               # backend task state, used to decide whether to call analyze() again
}
```

### Configuration Parameters

| Parameter                     | Type | Default | Description                      |
|-------------------------------|------|---------|----------------------------------|
| `target`                      | str | None | Platform to scan (required)      |
| `api_key`                     | str | None | API token/key                    |
| `server`                      | str | None | Server URL                       |
| `email`                       | str | None | User email                       |
| `owner`                       | str | None | GitHub/GitLab owner              |
| `repo`                        | str | None | Repository name                  |
| `branch`                      | str | None | Branch name                      |
| `scan_path`                   | str | None | Local path                       |
| `regex_file`                  | str | Default | Custom regex file                |
| `config_file`                 | str | Default | Config YAML file                 |
| `report_file`                 | str | "n0s1_report.json" | Output file                      |
| `report_format`               | str | "n0s1" | Report format                    |
| `post_comment`                | bool | False | Auto-post comments               |
| `skip_comment`                | bool | False | Skip comment scanning            |
| `show_matched_secret_on_logs` | bool | False | Show secrets in reports and logs |
| `ai_analysis`                 | bool | False | AI secret leak analysis          |
| `private`                     | bool | False | Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key. Without an API key, a scan otherwise sends its scan target and report format, never findings |
| `debug`                       | bool | False | Debug mode                       |
| `secret_manager`              | str | None | Suggested secret manager         |
| `contact_help`                | str | None | Help contact                     |
| `label`                       | str | None | Bot identifier                   |
| `timeout`                     | int | None | HTTP timeout (seconds)           |
| `limit`                       | int | None | Page limit                       |
| `insecure`                    | bool | False | Ignore SSL                       |
| `map`                         | str | None | Mapping depth                    |
| `map_file`                    | str | None | Map file path                    |
| `scope`                       | str | None | Search scope/query               |
| `report_uuid`                 | str | None | UUID to assign to the scan report (written to `uuid` in the report JSON at scan start); also used by `analyze()` to identify a previously uploaded report |
| `n0s1_token`                  | str | None | n0s1 API key; overrides `N0S1_TOKEN` env var |
| `wait`                        | int | None | Minutes to block waiting for AI analysis when used with `ai_analysis=True` |
| `allow_secret_upload`         | bool | False | Upload encrypted secrets to the n0s1 backend during AI analysis |
| `revoke`                      | str \| list[str] | None | Finding IDs whose live credential `analyze()` approves revoking (permanent) |
| `confirm_revoke`              | bool | False | Confirm the revocations in `revoke`; without it only the warning is logged |
| `validate`                    | bool \| str \| list[str] | None | `analyze()` tests the report's credentials again: `True` for all, or only these finding IDs |
| `cancel`                      | bool | False | `analyze()` cancels the report's AI analysis instead of advancing it |
| `max_items`                   | int | None | Stop after this many items (tickets, pages, messages, files) on any platform. Unlike `limit` (the page size of each request), it caps the scan itself |
| `exclude`                     | list[str] | None | `local_scan`: file or folder names to skip, on top of the default excludes |
| `default_excludes`            | bool | True | `local_scan`: `False` also scans the folders skipped by default (`node_modules`, `dist`, `.git/objects`, ...) |
| `git_branches`                | bool | False | `local_scan`: for git repositories in (or holding) `scan_path`, also scan the latest commit of every branch, read from git without checking out. Each file version is scanned once; versions identical to the working tree are skipped |
| `clone`                       | bool | False | `github_scan` / `gitlab_scan`: clone each repository (bare, latest commit of every branch) into a temporary folder, deleted after the scan, and scan it instead of calling the API for every file. Faster, no rate limits. `branch` still applies |
| `git_history`                 | bool | False | Also scan every older file version in the history of the branches (a secret committed and deleted later). `local_scan`: implies `git_branches`. `github_scan` / `gitlab_scan`: needs `clone=True` (makes a full clone instead of a shallow one); without it `scan()` raises `ValueError` |
| `run_revocations`             | bool | True | `False`: `analyze()` never sends an approved revocation; while one is approved it skips the validation step and returns `"revocation_pending"`. The MCP `analyze_report` tool uses `False` |

## Best Practices

1. **Secure Credentials**: Never hardcode API keys. Use environment variables or secret managers.

```python
import os

scanner_instance = scanner.SecretScanner(
    target="jira_scan",
    server=os.getenv("JIRA_SERVER"),
    email=os.getenv("JIRA_EMAIL"),
    api_key=os.getenv("JIRA_TOKEN")
)
```

2. **Error Handling**: Always wrap scans in try/except blocks.

3. **Custom Logging**: Implement custom logging for production use.

4. **Scope Wisely**: Use `scope` parameter to limit scan area and improve performance.

5. **Test First**: Start with `debug=True` and `post_comment=False` to verify behavior.

6. **Rate Limiting**: Use `timeout` and `limit` parameters to avoid API rate limits.

7. **Regular Scans**: Schedule periodic scans in your CI/CD pipeline.

## Examples Repository

See `src/n0s1/test/skd_tests.py` for comprehensive examples of all platform integrations.

## Support

- **GitHub Issues**: https://github.com/spark1security/n0s1/issues
- **Documentation**: https://spark1.us/n0s1doc
- **Website**: https://spark1.us/n0s1

## License

n0s1 is licensed under the Apache License 2.0. See LICENSE file for details.

