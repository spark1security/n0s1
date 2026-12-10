"""AI analysis verdicts reach MCP: analyze_report counts them and get_scan_findings returns
each finding's verdict (2026-12-10: report 159dff72 showed none over MCP)."""
import copy
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.mcp_tools import tools                       # noqa: E402
from n0s1.mcp_tools.context import ToolContext          # noqa: E402
from n0s1.mcp_tools.schemas import AnalysisStatus, Finding, Severity   # noqa: E402

UUID = "verdict-uuid-1"
RAW = "FAKK1234567890ABCDEF"     # synthetic


def _report(with_verdicts=True):
    findings = {
        "f1": {"id": "f1", "url": "https://example.com/page#L3", "mocked_secret": "FAKE****EXAMPLE",
               "details": {"matched_regex_config": {"id": "gitlab-pat-routable-versioned"}},
               "ai_report": {"request_validator": {"url": "https://gitlab.com/api/v4/x"}}},
        "f2": {"id": "f2", "url": "https://example.com/page#L4", "mocked_secret": "FAKE****OTHER",
               "details": {"matched_regex_config": {"id": "generic-api-key"}},
               "ai_report": {"request_validator": {"url": "https://gitlab.com/api/v4/user"}}},
    }
    if with_verdicts:
        findings["f1"]["ai_report"]["verdict"] = {
            "leak_status": "credential not valid", "leak_reason": "401 Unauthorized",
            "rule_result": "invalid"}
        findings["f2"]["ai_report"]["verdict"] = {
            "leak_status": "live valid credential", "leak_reason": "200 with the user's profile"}
        findings["f2"]["ai_report"]["analysis"] = {
            "identity": {"username": "someone"}, "metadata": {}, "capabilities": {"scopes": ["api"]},
            "requests": [{"headers": [["PRIVATE-TOKEN", RAW]]}]}
    return {"uuid": UUID, "findings": findings}


def _stdio():
    return ToolContext()


def _store_uploaded_scan(report):
    with patch("n0s1.mcp_tools.tools._scanner.SecretScanner") as M:
        inst = MagicMock()
        inst.scan.return_value = copy.deepcopy(report)
        inst.report_sensitive_json = {"findings": {"f1": {"sensitive_secret": RAW}}}
        inst.raw_chars_scanned = 0
        inst.mode, inst.uploaded, inst.connection_warning = "professional", True, None
        M.return_value = inst
        tools.scan_jira("https://example.atlassian.net", ai_analysis=True, ctx=_stdio())


class FindingSchema(unittest.TestCase):
    def test_no_verdict_fields_in_the_output_without_a_verdict(self):
        f = Finding(file="a", type="t", severity=Severity.high, redacted_match="x")
        self.assertEqual(set(f.model_dump(mode="json")), {"file", "line", "type", "severity", "redacted_match"})

    def test_verdict_fields_when_judged(self):
        f = tools._build_findings(_report(), None)
        by_id = {x.id: x.model_dump(mode="json") for x in f}
        self.assertEqual(by_id["f1"]["leak_status"], "credential not valid")
        self.assertEqual(by_id["f1"]["rule_result"], "invalid")
        self.assertNotIn("analysis", by_id["f1"])
        self.assertEqual(by_id["f2"]["analysis"]["capabilities"], {"scopes": ["api"]})
        self.assertNotIn("requests", by_id["f2"]["analysis"])      # never the requests that ran
        self.assertNotIn(RAW, json.dumps(by_id))


class AnalyzeReportVerdicts(unittest.TestCase):
    def setUp(self):
        tools._scan_store.clear()

    def _analyze(self, status, backend_report):
        with patch("n0s1.mcp_tools.tools._scanner.SecretScanner") as M:
            inst = MagicMock()
            inst.analyze.return_value = status
            inst.backend_report = backend_report
            M.return_value = inst
            return tools.analyze_report(UUID, n0s1_token="k", ctx=_stdio())

    def test_complete_counts_verdicts_and_points_to_findings(self):
        r = self._analyze("complete", _report())
        self.assertIsInstance(r, AnalysisStatus)
        self.assertEqual(r.verdicts, {"credential not valid": 1, "live valid credential": 1})
        self.assertIn("get_scan_findings", r.message)

    def test_no_verdicts_yet(self):
        r = self._analyze("pending_verdict", _report(with_verdicts=False))
        self.assertIsNone(r.verdicts)
        self.assertNotIn("Verdicts:", r.message)

    def test_findings_without_a_verdict_are_counted(self):
        rep = _report()
        del rep["findings"]["f2"]["ai_report"]["verdict"]
        self.assertEqual(self._analyze("cancelled", rep).verdicts,
                         {"credential not valid": 1, "not validated": 1})

    def test_verdicts_reach_the_stored_findings_and_keep_their_redaction(self):
        _store_uploaded_scan(_report(with_verdicts=False))
        before = {f.id: f.redacted_match for f in tools._scan_store[UUID].findings}
        self._analyze("complete", _report())
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("N0S1_TOKEN", None)
            page = tools.get_scan_findings(UUID, ctx=_stdio())
        got = {f.id: f for f in page.findings}
        self.assertEqual(got["f1"].leak_status, "credential not valid")
        self.assertEqual({k: f.redacted_match for k, f in got.items()}, before)


class GetScanFindingsFromBackend(unittest.TestCase):
    def setUp(self):
        tools._scan_store.clear()

    def test_unknown_uuid_reads_the_backend(self):
        with patch.object(tools.spark1, "Spark1") as S:
            S.return_value.get_scan_status.return_value = {"status": "complete", "report": _report()}
            page = tools.get_scan_findings(UUID, n0s1_token="k", ctx=_stdio())
        self.assertEqual(page.total, 2)
        self.assertEqual({f.leak_status for f in page.findings},
                         {"credential not valid", "live valid credential"})

    def test_uploaded_scan_gets_verdicts_written_after_the_scan(self):
        _store_uploaded_scan(_report(with_verdicts=False))
        with patch.object(tools.spark1, "Spark1") as S:
            S.return_value.get_scan_status.return_value = {"status": "complete", "report": _report()}
            page = tools.get_scan_findings(UUID, n0s1_token="k", ctx=_stdio())
        self.assertTrue(all(f.leak_status for f in page.findings))

    def test_backend_unreachable_falls_back_to_the_store(self):
        _store_uploaded_scan(_report(with_verdicts=False))
        with patch.object(tools.spark1, "Spark1") as S:
            S.return_value.get_scan_status.side_effect = RuntimeError("down")
            page = tools.get_scan_findings(UUID, n0s1_token="k", ctx=_stdio())
        self.assertEqual(page.total, 2)

    def test_unknown_uuid_without_a_key_still_raises(self):
        os.environ.pop("N0S1_TOKEN", None)
        with self.assertRaises(KeyError):
            tools.get_scan_findings("nope", ctx=_stdio())

    def test_http_transport_never_calls_the_backend_from_the_library(self):
        with patch.object(tools.spark1, "Spark1") as S, self.assertRaises(KeyError):
            tools.get_scan_findings(UUID, n0s1_token="k", ctx=ToolContext(user_id="u1"))
        S.assert_not_called()


if __name__ == "__main__":
    unittest.main()
