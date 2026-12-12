"""Pydantic response models for n0s1 MCP tool outputs.

All models are transport-agnostic.  Raw secret values must never appear in
any instance of these models — redaction is enforced in tools.py before
findings reach this layer.
"""
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, model_serializer


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


# Verdict fields: set once AI analysis has judged the finding, left out of the output before.
_VERDICT_FIELDS = ("id", "leak_status", "leak_reason", "rule_result", "analysis")
# Optional fields left out of the output when absent, as the verdict fields are.
_OPTIONAL_FIELDS = _VERDICT_FIELDS + ("branches", "history")


class Finding(BaseModel):
    """A single redacted secret finding, with the AI analysis verdict once there is one."""

    file: str
    line: Optional[int] = None
    type: str
    severity: Severity
    redacted_match: str
    id: Optional[str] = None
    # "live valid credential" | "credential not valid" | "unable to validate" | "error testing"
    leak_status: Optional[str] = None
    leak_reason: Optional[str] = None
    # Rule path only: "valid" | "invalid" | "revoked" | "needs_validation" | "unknown"
    rule_result: Optional[str] = None
    # A live credential's identity / metadata / capabilities, when the rule analyzes it
    analysis: Optional[Dict[str, Any]] = None
    # Git branches holding the leaked file version (scans that read git: clone, git_branches),
    # default branch first. file then names the first one (or links to its commit).
    branches: Optional[List[str]] = None
    # True when the leaked file version is only in the git history (git_history): no branch
    # holds it anymore, but the secret was committed and still has to be rotated. file then
    # names the commit that added it, and branches those whose history holds that commit.
    history: Optional[bool] = None

    @model_serializer(mode="wrap")
    def _drop_empty_verdict(self, handler):
        data = handler(self)
        for name in _OPTIONAL_FIELDS:
            if data.get(name) is None:
                data.pop(name, None)
        return data


class Usage(BaseModel):
    """Token-usage accounting block."""

    tokens_in_estimate: int
    tokens_out_actual: int
    tokens_saved_estimate: int
    savings_pct: float


class ScanSummary(BaseModel):
    """Aggregate counts from a completed scan."""

    total_findings: int
    by_severity: Dict[Severity, int]
    by_type: Dict[str, int]


class ScanResult(BaseModel):
    """Full result returned by every scan_* tool."""

    report_uuid: str
    status: Literal["pending", "running", "complete", "failed"]
    summary: ScanSummary
    findings: Optional[List[Finding]] = None
    next_cursor: Optional[str] = None
    usage: Usage
    ai_analysis_status: Optional[str] = None
    # How the scan ran: "community" (no n0s1 API key, or it was rejected) or "professional".
    mode: Optional[str] = None
    # Whether the n0s1 backend stored the (redacted) report.
    uploaded: Optional[bool] = None
    # Anything the caller should tell the user: a rejected key, a failed upload, an error.
    message: Optional[str] = None


class Status(BaseModel):
    """Lightweight status check for an existing scan."""

    report_uuid: str
    status: Literal["pending", "running", "complete", "failed"]
    progress_pct: Optional[float] = None
    error: Optional[str] = None
    ai_analysis_status: Optional[str] = None


class AnalysisStatus(BaseModel):
    """Result returned by analyze_report."""

    report_uuid: str
    ai_analysis_status: str
    message: str
    # Once verdicts exist: findings per leak_status ("not validated" for findings without
    # one). get_scan_findings returns each finding's verdict.
    verdicts: Optional[Dict[str, int]] = None


class FindingsPage(BaseModel):
    """Paginated findings list for an existing scan."""

    report_uuid: str
    findings: List[Finding]
    next_cursor: Optional[str] = None
    total: int
    usage: Usage
