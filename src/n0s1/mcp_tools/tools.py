"""Transport-agnostic MCP tool functions for n0s1 secret scanning.

Each function wraps the existing :class:`n0s1.scanner.SecretScanner`; no
transport (stdio, HTTP, MCP SDK) code is imported here.

Authentication credentials are read from environment variables by the
underlying scanner, matching the existing CLI behaviour.  The transport
layer may pre-populate env vars via ToolContext.token_id in a later phase.

Runner dispatch:
  ctx.runner == "DOCKER"  ->  local SecretScanner (default)
  ctx.runner == "AWS"     ->  local SecretScanner (AWS Lambda dispatch
                               is reserved for Phase A4)

Scan state (report_uuid -> ScanResult) is kept in a module-level dict so
that get_scan_status and get_scan_findings can serve results after the
synchronous scan completes.  Replace with a persistent store in Phase A4.
"""
import json
import os
import threading
import uuid
from typing import Dict, List, Optional

import n0s1.scanner as _scanner
from n0s1.controllers import spark1

from n0s1.mcp_tools.context import ToolContext
from n0s1.mcp_tools.redaction import redact_match
from n0s1.mcp_tools.schemas import (
    AnalysisStatus,
    Finding,
    FindingsPage,
    ScanResult,
    ScanSummary,
    Severity,
    Status,
    Usage,
)
from n0s1.mcp_tools.usage import usage_block

# ---------------------------------------------------------------------------
# In-memory scan state
# ---------------------------------------------------------------------------

_scan_store: Dict[str, ScanResult] = {}
_error_store: Dict[str, str] = {}
_store_lock = threading.Lock()

_PAGE_SIZE = 50


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _dispatch_scan(target: str, scanner_kwargs: dict, ctx: ToolContext):
    """Instantiate SecretScanner and run a scan.

    Both "DOCKER" and "AWS" runners use the local scanner in this phase.
    AWS Lambda dispatch will be wired in Phase A4.

    Returns:
        (report_json, sensitive_json, raw_chars_scanned) tuple.
    """
    if scanner_kwargs.get("git_history") and not scanner_kwargs.get("clone") \
            and target in ("github_scan", "gitlab_scan"):
        raise ValueError("git_history needs clone=true: the history is read from a clone")
    s = _scanner.SecretScanner(target=target, **scanner_kwargs)
    s.stop_event = getattr(ctx, "stop_event", None)
    report_json = s.scan()
    return report_json, s.report_sensitive_json, s.raw_chars_scanned, scan_outcome(s)


def scan_outcome(s) -> dict:
    """mode / uploaded / message of a finished SecretScanner.scan(), for ScanResult."""
    def typed(name, kind):
        value = getattr(s, name, None)
        return value if isinstance(value, kind) else None
    mode = typed("mode", str)
    uploaded = typed("uploaded", bool)
    message = typed("connection_warning", str)
    if message is None and mode == "professional" and uploaded is False:
        message = "The scan ran, but its report could not be uploaded to the n0s1 backend."
    return {"mode": mode, "uploaded": uploaded, "message": message}


def _build_findings(report_json: dict, sensitive_json: Optional[dict]) -> List[Finding]:
    """Convert scanner report dict to a list of redacted :class:`Finding` objects."""
    results: List[Finding] = []
    for fid, f in (report_json.get("findings") or {}).items():
        matched_cfg = f.get("details", {}).get("matched_regex_config") or {}
        secret_type = matched_cfg.get("id", "unknown")

        # Use the raw matched secret (from sensitive_json) ONLY to produce the
        # redacted placeholder — it must never appear in any returned object.
        raw = ""
        if sensitive_json:
            raw = (
                sensitive_json.get("findings", {}).get(fid, {}).get("sensitive_secret", "")
            )
        if not raw:
            # Fall back to mocked_secret (example substitution) if sensitive
            # data is unavailable (e.g. scan ran with show_matched_secret_on_logs=False
            # and report_sensitive_json was not populated).
            raw = f.get("mocked_secret", "") or f.get("secret", "")

        redacted = redact_match(str(raw), secret_type)

        url = f.get("url", "")
        line_number: Optional[int] = None
        if "#L" in url:
            try:
                line_number = int(url.split("#L")[-1])
            except (ValueError, IndexError):
                pass

        verdict = (f.get("ai_report") or {}).get("verdict") or {}
        results.append(
            Finding(
                file=url,
                line=line_number,
                type=secret_type,
                # Existing regex rules carry no severity field; defaulting to
                # "high" until a severity taxonomy is added in a later phase.
                severity=Severity.high,
                redacted_match=redacted,
                id=str(fid),
                leak_status=verdict.get("leak_status"),
                leak_reason=verdict.get("leak_reason"),
                rule_result=verdict.get("rule_result"),
                analysis=_verdict_analysis((f.get("ai_report") or {}).get("analysis")),
                branches=finding_branches(f),
                history=finding_history(f),
            )
        )
    return results


def finding_branches(finding: dict) -> Optional[List[str]]:
    """The git branches a report finding was found on (details.git.branches), else None."""
    branches = ((finding.get("details") or {}).get("git") or {}).get("branches")
    return [str(b) for b in branches] if branches else None


def finding_history(finding: dict) -> Optional[bool]:
    """True for a report finding only in the git history (details.git.history), else None."""
    return True if ((finding.get("details") or {}).get("git") or {}).get("history") else None


def _verdict_analysis(analysis) -> Optional[dict]:
    """ai_report.analysis of a live credential (identity / metadata / capabilities), as the
    dashboard shows it. Never the requests that produced it."""
    if not isinstance(analysis, dict):
        return None
    return {k: analysis.get(k) or {} for k in ("identity", "metadata", "capabilities")}


def _verdict_counts(findings: List[Finding]) -> Optional[Dict[str, int]]:
    """Findings per leak_status, or None while no finding has a verdict."""
    if not any(f.leak_status for f in findings):
        return None
    counts: Dict[str, int] = {}
    for f in findings:
        key = f.leak_status or "not validated"
        counts[key] = counts.get(key, 0) + 1
    return counts


def _remember_backend_findings(report_uuid: str, report: dict) -> List[Finding]:
    """Put the verdicts from the backend's copy of a report into the scan store and return
    the findings. Findings this process already holds keep their redaction (made from the
    raw secret); only the verdict fields come from the backend."""
    fresh = _build_findings(report, None)
    with _store_lock:
        stored = _scan_store.get(report_uuid)
        if stored is not None and stored.findings:
            by_id = {f.id: f for f in fresh}
            merged = []
            for f in stored.findings:
                src = by_id.get(f.id)
                merged.append(f if src is None else f.model_copy(update={
                    name: getattr(src, name) for name in
                    ("leak_status", "leak_reason", "rule_result", "analysis")}))
            fresh = merged
        if stored is not None:
            _scan_store[report_uuid] = stored.model_copy(update={"findings": fresh})
    return fresh


def _build_summary(findings: List[Finding]) -> ScanSummary:
    by_severity: Dict[Severity, int] = {}
    by_type: Dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_type[f.type] = by_type.get(f.type, 0) + 1
    return ScanSummary(
        total_findings=len(findings),
        by_severity=by_severity,
        by_type=by_type,
    )


def _run_platform_scan(
    target: str,
    scanner_kwargs: dict,
    ctx: ToolContext,
    tool_name: str,
    input_repr,
    *,
    ai_analysis: bool = False,
) -> ScanResult:
    """Run a scan, build a ScanResult, persist it, fire the event callback.

    The scanner always uploads the report to the n0s1 backend, which assigns a
    UUID.  That backend UUID is used as report_uuid so that subsequent
    analyze_report / get_scan_status calls work correctly.
    """
    local_uuid = str(uuid.uuid4())
    report_uuid = local_uuid
    result: ScanResult
    error_msg: Optional[str] = None

    try:
        report_json, sensitive_json, raw_chars, outcome = _dispatch_scan(target, scanner_kwargs, ctx)
        backend_uuid = report_json.get("uuid") if report_json else None
        if backend_uuid:
            report_uuid = backend_uuid
        findings = _build_findings(report_json, sensitive_json)
        summary = _build_summary(findings)
        use = usage_block(raw_chars, report_json)
        result = ScanResult(
            report_uuid=report_uuid,
            status="complete",
            summary=summary,
            findings=findings,
            usage=use,
            ai_analysis_status="pending" if ai_analysis and outcome.get("uploaded") is not False else None,
            **outcome,
        )
    except Exception as exc:
        error_msg = str(exc)
        result = ScanResult(
            report_uuid=report_uuid,
            status="failed",
            message=f"Scan failed: {error_msg}",
            summary=ScanSummary(total_findings=0, by_severity={}, by_type={}),
            usage=Usage(
                tokens_in_estimate=0,
                tokens_out_actual=0,
                tokens_saved_estimate=0,
                savings_pct=0.0,
            ),
        )

    with _store_lock:
        _scan_store[report_uuid] = result
        if error_msg:
            _error_store[report_uuid] = error_msg

    if ctx.on_scan_event is not None:
        ctx.on_scan_event(
            {
                "report_uuid": report_uuid,
                "tool_name": tool_name,
                "tokens_in_estimate": result.usage.tokens_in_estimate,
                "tokens_out_actual": result.usage.tokens_out_actual,
                "tokens_saved_estimate": result.usage.tokens_saved_estimate,
            }
        )

    return result


# ---------------------------------------------------------------------------
# Scope builders
# ---------------------------------------------------------------------------


def _jira_scope(project_key: Optional[str], since: Optional[str]) -> Optional[str]:
    parts = []
    if project_key:
        parts.append(f'project = "{project_key}"')
    if since:
        parts.append(f'created >= "{since}"')
    return ("jql:" + " AND ".join(parts)) if parts else None


def _confluence_scope(space_key: Optional[str], since: Optional[str]) -> Optional[str]:
    parts = []
    if space_key:
        parts.append(f'space = "{space_key}"')
    if since:
        parts.append(f'created >= "{since}"')
    return ("cql:" + " AND ".join(parts)) if parts else None


def _search_scope(query: Optional[str]) -> Optional[str]:
    return f"search:{query}" if query else None


# ---------------------------------------------------------------------------
# Public tool functions
# ---------------------------------------------------------------------------


def scan_jira(
    workspace_url: str,
    project_key: Optional[str] = None,
    since: Optional[str] = None,
    *,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    email: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Jira workspace for leaked secrets.

    Credentials are read from JIRA_TOKEN and JIRA_EMAIL env vars, or may be
    passed directly via api_key / email for backwards compatibility.
    Set ai_analysis=True and n0s1_token to queue async AI credential validation
    after the scan (requires a n0s1 Professional account).
    """
    effective_scope = scope or _jira_scope(project_key, since)
    kwargs: dict = {
        "server": workspace_url,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if effective_scope:
        kwargs["scope"] = effective_scope
    if api_key:
        kwargs["api_key"] = api_key
    if email:
        kwargs["email"] = email
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "jira_scan",
        kwargs,
        ctx,
        "scan_jira",
        {"workspace_url": workspace_url, "project_key": project_key, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_confluence(
    workspace_url: str,
    space_key: Optional[str] = None,
    since: Optional[str] = None,
    *,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    email: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Confluence workspace for leaked secrets.

    Credentials are read from CONFLUENCE_TOKEN / JIRA_TOKEN and
    CONFLUENCE_EMAIL / JIRA_EMAIL env vars, or may be passed directly
    via api_key / email for backwards compatibility.
    """
    effective_scope = scope or _confluence_scope(space_key, since)
    kwargs: dict = {
        "server": workspace_url,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if effective_scope:
        kwargs["scope"] = effective_scope
    if api_key:
        kwargs["api_key"] = api_key
    if email:
        kwargs["email"] = email
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "confluence_scan",
        kwargs,
        ctx,
        "scan_confluence",
        {"workspace_url": workspace_url, "space_key": space_key, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_slack(
    workspace_url: Optional[str] = None,
    channel: Optional[str] = None,
    since: Optional[str] = None,
    *,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Slack workspace for leaked secrets.

    Credentials are read from the SLACK_TOKEN env var, or may be passed
    directly via api_key for backwards compatibility.
    workspace_url is optional and recorded for traceability only.
    """
    scope = _search_scope(channel)
    kwargs: dict = {
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if scope:
        kwargs["scope"] = scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "slack_scan",
        kwargs,
        ctx,
        "scan_slack",
        {"workspace_url": workspace_url, "channel": channel, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_asana(
    workspace_url: Optional[str] = None,
    project: Optional[str] = None,
    since: Optional[str] = None,
    *,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan an Asana workspace for leaked secrets.

    Credentials are read from the ASANA_TOKEN env var, or may be passed
    directly via api_key for backwards compatibility.
    """
    effective_scope = scope or _search_scope(project)
    kwargs: dict = {
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if effective_scope:
        kwargs["scope"] = effective_scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "asana_scan",
        kwargs,
        ctx,
        "scan_asana",
        {"workspace_url": workspace_url, "project": project, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_linear(
    workspace_url: Optional[str] = None,
    team: Optional[str] = None,
    since: Optional[str] = None,
    *,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Linear workspace for leaked secrets.

    Credentials are read from the LINEAR_TOKEN env var, or may be passed
    directly via api_key for backwards compatibility.
    """
    scope = _search_scope(team)
    kwargs: dict = {
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if scope:
        kwargs["scope"] = scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "linear_scan",
        kwargs,
        ctx,
        "scan_linear",
        {"workspace_url": workspace_url, "team": team, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_zendesk(
    workspace_url: str,
    since: Optional[str] = None,
    *,
    api_key: Optional[str] = None,
    email: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Zendesk workspace for leaked secrets.

    Credentials are read from ZENDESK_TOKEN, ZENDESK_EMAIL, and
    ZENDESK_SERVER env vars.  workspace_url overrides ZENDESK_SERVER.
    api_key / email may be passed directly for backwards compatibility.
    """
    kwargs: dict = {
        "server": workspace_url,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if api_key:
        kwargs["api_key"] = api_key
    if email:
        kwargs["email"] = email
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "zendesk_scan",
        kwargs,
        ctx,
        "scan_zendesk",
        {"workspace_url": workspace_url, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_wrike(
    workspace_url: Optional[str] = None,
    since: Optional[str] = None,
    *,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a Wrike workspace for leaked secrets.

    Credentials are read from the WRIKE_TOKEN env var, or may be passed
    directly via api_key for backwards compatibility.
    """
    kwargs: dict = {
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if scope:
        kwargs["scope"] = scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "wrike_scan",
        kwargs,
        ctx,
        "scan_wrike",
        {"workspace_url": workspace_url, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_github(
    repo: str,
    since: Optional[str] = None,
    *,
    branch: Optional[str] = None,
    clone: bool = False,
    git_history: bool = False,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a GitHub repository for leaked secrets.

    Args:
        repo: "owner/repo" or just "owner" to scan all repos for that owner.
        branch: specific branch to scan (optional).
        scope: raw search query e.g. "search:org:myorg" (optional).
        clone: scan a temporary clone instead of the API (optional, default False): bare,
            latest commit of every branch, deleted after each repository. Much faster for
            repos with many branches and free of API rate limits; each file version is
            scanned once, and its findings list the branches holding it.
        git_history: with clone, clone the whole history and also scan every older file
            version of the branches (a secret committed and deleted later); such findings
            have history=True and link to the commit that added the file version.

    Credentials are read from the GITHUB_TOKEN env var, or may be passed
    directly via api_key for backwards compatibility.
    """
    parts = repo.split("/", 1)
    owner = parts[0] if len(parts) > 1 else repo
    repo_name = parts[1] if len(parts) > 1 else ""
    kwargs: dict = {
        "owner": owner,
        "repo": repo_name,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if branch:
        kwargs["branch"] = branch
    if clone:
        kwargs["clone"] = True
    if git_history:
        kwargs["git_history"] = True
    if scope:
        kwargs["scope"] = scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "github_scan",
        kwargs,
        ctx,
        "scan_github",
        {"repo": repo, "since": since},
        ai_analysis=ai_analysis,
    )


def scan_gitlab(
    repo: str,
    since: Optional[str] = None,
    *,
    server: Optional[str] = None,
    branch: Optional[str] = None,
    clone: bool = False,
    git_history: bool = False,
    scope: Optional[str] = None,
    api_key: Optional[str] = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    ai_analysis: bool = False,
    n0s1_token: Optional[str] = None,
    allow_secret_upload: bool = False,
    report_uuid: Optional[str] = None,
    max_items: Optional[int] = None,
    private: bool = False,
    ctx: ToolContext,
) -> ScanResult:
    """Scan a GitLab project for leaked secrets.

    Args:
        repo: "group/project" or just "group" to scan all projects.
        server: GitLab server URL (default: https://gitlab.com).
        branch: specific branch to scan (optional).
        clone: scan a temporary clone instead of the API (optional, default False): bare,
            latest commit of every branch, deleted after each repository. Much faster for
            repos with many branches and free of API rate limits; each file version is
            scanned once, and its findings list the branches holding it.
        git_history: with clone, clone the whole history and also scan every older file
            version of the branches (a secret committed and deleted later); such findings
            have history=True and link to the commit that added the file version.

    Credentials are read from GITLAB_TOKEN env var;
    server defaults to GITLAB_URL or https://gitlab.com.
    api_key may be passed directly for backwards compatibility.
    """
    parts = repo.split("/", 1)
    owner = parts[0] if len(parts) > 1 else repo
    project = parts[1] if len(parts) > 1 else ""
    kwargs: dict = {
        "owner": owner,
        "repo": project,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "ai_analysis": ai_analysis,
        "allow_secret_upload": allow_secret_upload,
    }
    if server:
        kwargs["server"] = server
    if branch:
        kwargs["branch"] = branch
    if clone:
        kwargs["clone"] = True
    if git_history:
        kwargs["git_history"] = True
    if scope:
        kwargs["scope"] = scope
    if api_key:
        kwargs["api_key"] = api_key
    if n0s1_token:
        kwargs["n0s1_token"] = n0s1_token
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True
    return _run_platform_scan(
        "gitlab_scan",
        kwargs,
        ctx,
        "scan_gitlab",
        {"repo": repo, "since": since},
        ai_analysis=ai_analysis,
    )


# ---------------------------------------------------------------------------
# Read-only tools (no on_scan_event)
# ---------------------------------------------------------------------------


def _backend_scan_status(report_uuid: str, n0s1_token: Optional[str]) -> Optional[Status]:
    """The scan as the n0s1 backend stores it, or None (no token, unknown UUID, HTTP error)."""
    if not n0s1_token:
        return None
    try:
        data = spark1.Spark1(token_auth=n0s1_token).get_scan_status(report_uuid)
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("status") not in ("pending", "running", "complete", "failed"):
        return None
    ai_status = data.get("ai_analysis_status")
    if ai_status == "failed" and data.get("ai_failure_reason") == "stale":
        ai_status = "expired"          # as analyze_report and the HTTP MCP server report it
    return Status(
        report_uuid=report_uuid,
        status=data["status"],
        progress_pct=100.0 if data["status"] == "complete" else None,
        ai_analysis_status=ai_status,
    )


def get_scan_status(report_uuid: str, *, n0s1_token: Optional[str] = None, ctx: ToolContext) -> Status:
    """Return the current status of an existing scan.

    Scans started in this process come from the in-process store. Once a scan is
    complete, or for a UUID this process doesn't know (a scan started elsewhere or
    before a restart), the n0s1 backend is asked when an API key is available
    (n0s1_token, else N0S1_TOKEN), so ai_analysis_status is current. The HTTP
    transport (ctx.user_id set) reads its own database instead.

    Returns status="pending" if the report_uuid is not known here or on the backend.
    ai_analysis_status reflects the backend AI analysis state machine ("expired"
    for an analysis the backend gave up on); None when the scan has no AI analysis.
    """
    with _store_lock:
        result = _scan_store.get(report_uuid)
        error = _error_store.get(report_uuid) if result and result.status == "failed" else None

    stdio = ctx is not None and ctx.user_id is None
    if stdio and (result is None or result.status == "complete"):
        remote = _backend_scan_status(report_uuid, n0s1_token or os.getenv("N0S1_TOKEN"))
        if remote is not None:
            return remote

    if result is None:
        return Status(report_uuid=report_uuid, status="pending")

    return Status(
        report_uuid=report_uuid,
        status=result.status,
        progress_pct=100.0 if result.status == "complete" else None,
        error=error,
        ai_analysis_status=result.ai_analysis_status,
    )


def analyze_report(
    report_uuid: str,
    *,
    n0s1_token: Optional[str] = None,
    report_file: Optional[str] = None,
    wait_minutes: Optional[int] = None,
    ctx: ToolContext,
) -> AnalysisStatus:
    """Submit or advance async AI analysis for a previously uploaded report.

    Call once after a scan to queue analysis, then call again periodically
    until ai_analysis_status is "complete", "failed", "cancelled" or "expired".  Pass wait_minutes
    to block internally until a terminal state or the timeout elapses.

    Args:
        report_uuid:  UUID returned by a scan_* tool or a previous analyze_report call.
        n0s1_token:   n0s1 API key; overrides the N0S1_TOKEN environment variable.
        report_file:  Path to the local report JSON file.  Required when the backend
                      is in "waiting_client" state so real credentials can be injected
                      into the HTTP validator requests.
        wait_minutes: If set, poll the backend (at the pace it suggests in
                      n0s1_tasks.next_poll_after, else every 30 s) until a terminal
                      state or this many minutes elapse.  Returns
                      ai_analysis_status="timeout" if the deadline is reached.

    Returns:
        AnalysisStatus with ai_analysis_status set to one of:
          "pending"         — queued; backend generating request templates
          "waiting_client"  — templates ready; call again (with report_file) to execute
          "pending_verdict" — responses uploaded; backend computing verdicts
          "pending_step4_batch" — backend computing verdicts (batch in flight)
          "complete"        — verdicts written; report_file updated if provided
          "failed"          — unrecoverable error
          "cancelled"       — cancelled by the user (terminal)
          "expired"         — not advanced in time; the backend gave up (terminal)
          "revocation_pending" — a revocation is approved; nothing was sent. It runs only
                              from `n0s1 analyze` (CLI), never through MCP
          "submitted"       — first-time submission (no prior record on backend)
          "skipped"         — the scan has no AI analysis; nothing to advance
          "error"           — misconfiguration or HTTP failure
          "timeout"         — wait_minutes elapsed before analysis reached a terminal state
    """
    s = _scanner.SecretScanner(
        report_uuid=report_uuid,
        report_file=report_file,
        n0s1_token=n0s1_token,
        run_revocations=False,   # revoking is a human action from the CLI or dashboard, never MCP
    )
    if wait_minutes is not None:
        ai_status = s.analyze_blocking(wait_minutes)
    else:
        ai_status = s.analyze()

    _STATUS_MESSAGES = {
        "pending": "AI analysis queued — backend is generating request templates.",
        "waiting_client": "Backend ready — call analyze_report again with report_file to execute HTTP validators.",
        "pending_verdict": "HTTP responses uploaded — backend is computing verdicts.",
        "pending_step4_batch": "Backend is computing verdicts.",
        "complete": "AI analysis complete.",
        "failed": "AI analysis failed on the backend.",
        "cancelled": "AI analysis was cancelled. Verdicts computed before the cancel are kept; "
                     "run a new scan with AI analysis to validate the rest.",
        "revocation_pending": ("A credential revocation is approved for this scan. It runs when you run "
                               "`n0s1 analyze` yourself, not through MCP. Nothing was sent."),
        "expired": "AI analysis expired: it was not advanced in time. Run a new scan with AI analysis "
                   "to validate the credentials.",
        "submitted": f"Report submitted for AI analysis. Report UUID: {report_uuid}",
        "skipped": "Nothing to advance: this scan was uploaded without AI analysis, and AI analysis "
                   "can't be added to an existing scan. To validate its credentials, run a new scan "
                   "with AI analysis (ai_analysis=true on a remote scan_* tool, or "
                   "`n0s1 local_scan --ai-analysis` for local files).",
        "error": "analyze() encountered an error — check logs for details.",
        "timeout": f"Timed out after {wait_minutes}m — analysis still in progress. Call again to retry." if wait_minutes is not None else "Timed out waiting for analysis — still in progress. Call again to retry.",
    }
    message = _STATUS_MESSAGES.get(ai_status, f"Unknown status: {ai_status}")

    verdicts = None
    report = getattr(s, "backend_report", None)
    if isinstance(report, dict) and report.get("findings"):
        verdicts = _verdict_counts(_remember_backend_findings(report_uuid, report))
    if verdicts:
        listed = ", ".join(f"{n} {status}" for status, n in sorted(verdicts.items()))
        message += f" Verdicts: {listed}. get_scan_findings returns each finding's verdict."

    with _store_lock:
        stored = _scan_store.get(report_uuid)
        if stored is not None:
            _scan_store[report_uuid] = stored.model_copy(
                update={"ai_analysis_status": ai_status}
            )

    return AnalysisStatus(
        report_uuid=report_uuid,
        ai_analysis_status=ai_status,
        message=message,
        verdicts=verdicts,
    )


def _backend_report(report_uuid: str, n0s1_token: Optional[str]) -> Optional[dict]:
    """The report as the n0s1 backend stores it (verdicts included), or None."""
    if not n0s1_token:
        return None
    try:
        data = spark1.Spark1(token_auth=n0s1_token).get_scan_status(report_uuid)
    except Exception:
        return None
    report = data.get("report") if isinstance(data, dict) else None
    return report if isinstance(report, dict) else None


def get_scan_findings(
    report_uuid: str,
    page: Optional[str] = None,
    severity: Optional[Severity] = None,
    *,
    n0s1_token: Optional[str] = None,
    ctx: ToolContext,
) -> FindingsPage:
    """Return a page of findings for an existing scan, each with its AI analysis verdict
    (leak_status, leak_reason, rule_result, analysis) once it has one.

    For a scan uploaded to the n0s1 backend, or one this process doesn't know (started
    elsewhere or before a restart), the backend's copy is read when an API key is available
    (n0s1_token, else N0S1_TOKEN): verdicts are written there after the scan.

    Args:
        report_uuid: UUID returned by the originating scan_* call.
        page:        Opaque cursor from a previous FindingsPage.next_cursor;
                     None for the first page.
        severity:    Optional filter — only return findings at this severity.

    Raises:
        KeyError: if report_uuid is not found in the scan store or on the backend.
    """
    with _store_lock:
        result = _scan_store.get(report_uuid)

    all_findings: Optional[List[Finding]] = None
    stdio = ctx is not None and ctx.user_id is None
    if stdio and (result is None or result.uploaded):
        report = _backend_report(report_uuid, n0s1_token or os.getenv("N0S1_TOKEN"))
        if report is not None:
            all_findings = _remember_backend_findings(report_uuid, report)

    if all_findings is None:
        if result is None:
            raise KeyError(f"No scan found with report_uuid={report_uuid!r}")
        all_findings = result.findings or []
    if severity is not None:
        all_findings = [f for f in all_findings if f.severity == severity]

    cursor: dict = json.loads(page) if page else {"offset": 0, "page_size": _PAGE_SIZE}
    offset: int = cursor.get("offset", 0)
    page_size: int = cursor.get("page_size", _PAGE_SIZE)

    page_findings = all_findings[offset : offset + page_size]
    next_offset = offset + page_size
    next_cursor = (
        json.dumps({"offset": next_offset, "page_size": page_size})
        if next_offset < len(all_findings)
        else None
    )

    use = usage_block(
        [f.model_dump() for f in all_findings],
        [f.model_dump() for f in page_findings],
    )

    return FindingsPage(
        report_uuid=report_uuid,
        findings=page_findings,
        next_cursor=next_cursor,
        total=len(all_findings),
        usage=use,
    )
