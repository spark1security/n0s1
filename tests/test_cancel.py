"""`n0s1 analyze --cancel`, and how analyze reports a cancelled or expired AI analysis."""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import scanner  # noqa: E402
from n0s1.controllers import spark1  # noqa: E402


def _scanner(**kw):
    return scanner.SecretScanner(report_uuid="u-1", n0s1_token="t", **kw)


def _run(client, **kw):
    with patch.object(scanner.spark1, "Spark1", return_value=client):
        return _scanner(**kw).analyze()


class CancelFlagTest(unittest.TestCase):
    def test_cancels_and_does_nothing_else(self):
        client = MagicMock()
        client.cancel_ai_analysis.return_value = (200, {"ai_analysis_status": "cancelled"})
        self.assertEqual(_run(client, cancel=True), "cancel_ok")
        client.cancel_ai_analysis.assert_called_once_with("u-1")
        client.get_scan_status.assert_not_called()          # no validation step runs
        client.approve_revocation.assert_not_called()

    def test_already_cancelled_is_fine(self):
        client = MagicMock()
        client.cancel_ai_analysis.return_value = (409, {"error": "not_in_progress", "ai_analysis_status": "cancelled"})
        self.assertEqual(_run(client, cancel=True), "cancel_ok")

    def test_refusals_are_errors(self):
        for status, body in [
            (409, {"error": "not_in_progress", "message": "AI analysis is not running for this scan.",
                   "ai_analysis_status": "complete"}),
            (409, {"error": "revocation_pending", "message": "A credential revocation is queued or running."}),
            (404, {}), (403, {}), (500, {}), (None, {}),
        ]:
            client = MagicMock()
            client.cancel_ai_analysis.return_value = (status, body)
            with self.subTest(status=status, body=body):
                self.assertEqual(_run(client, cancel=True), "error")

    def test_refusal_message_comes_from_the_backend(self):
        client = MagicMock()
        client.cancel_ai_analysis.return_value = (409, {"error": "revocation_pending",
                                                        "message": "A credential revocation is queued or running."})
        s = _scanner(cancel=True)
        logged = []
        s.log_message = lambda msg, *a, **k: logged.append(msg)
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            s.analyze()
        self.assertTrue(any("revocation is queued or running" in m for m in logged), logged)

    def test_cannot_be_combined_with_revoke(self):
        client = MagicMock()
        self.assertEqual(_run(client, cancel=True, revoke=["f1"], confirm_revoke=True), "error")
        client.cancel_ai_analysis.assert_not_called()
        client.approve_revocation.assert_not_called()

    def test_set_keeps_the_flag(self):
        s = _scanner()
        self.assertFalse(s.cancel)
        s.set(cancel=True)
        self.assertTrue(s.cancel)
        s.set(report_uuid="other")
        self.assertTrue(s.cancel)

    def test_wait_stops_after_the_cancel(self):
        client = MagicMock()
        client.cancel_ai_analysis.return_value = (200, {})
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(_scanner(cancel=True).analyze_blocking(1), "cancel_ok")
        client.cancel_ai_analysis.assert_called_once()

    def test_flag_parses(self):
        from n0s1 import n0s1 as cli
        with patch.object(sys, "argv", ["n0s1", "analyze", "--report-uuid", "u", "--cancel"]):
            args = cli.init_argparse().parse_args()
        self.assertTrue(args.cancel)
        with patch.object(sys, "argv", ["n0s1", "analyze", "--report-uuid", "u"]):
            self.assertFalse(cli.init_argparse().parse_args().cancel)


class CancelledStatusTest(unittest.TestCase):
    def test_cancelled_scan_is_reported_and_terminal(self):
        client = MagicMock()
        client.get_scan_status.return_value = {
            "ai_analysis_status": "cancelled", "ai_failure_reason": "cancelled_by_user",
            "n0s1_tasks": {"tasks": {"ai_validation": {"state": "cancelled", "finished_at": "2026-12-05T20:31:00+00:00"}}},
        }
        s = _scanner()
        logged = []
        s.log_message = lambda msg, *a, **k: logged.append(msg)
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(s.analyze(), "cancelled")
        self.assertTrue(any("was cancelled on 2026-12-05T20:31:00+00:00" in m for m in logged), logged)
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(_scanner().analyze_blocking(1), "cancelled")   # --wait doesn't keep polling

    def test_expired_scan_is_not_called_failed(self):
        client = MagicMock()
        client.get_scan_status.return_value = {"ai_analysis_status": "failed", "ai_failure_reason": "stale",
                                               "n0s1_tasks": {"tasks": {"ai_validation": {"state": "failed"}}}}
        self.assertEqual(_run(client), "expired")
        client.get_scan_status.return_value = {"ai_analysis_status": "failed", "ai_failure_reason": "provider_timeout"}
        self.assertEqual(_run(client), "failed")


class ExitCodeTest(unittest.TestCase):
    def _exit_code(self, status, extra=()):
        from n0s1 import n0s1 as cli
        with patch.object(sys, "argv", ["n0s1", "analyze", "--report-uuid", "u", *extra]), \
                patch.object(cli.scanner.SecretScanner, "analyze", return_value=status), \
                self.assertRaises(SystemExit) as ctx:
            cli.main()
        return ctx.exception.code

    def test_exit_codes(self):
        self.assertEqual(self._exit_code("cancel_ok", ["--cancel"]), 0)
        self.assertEqual(self._exit_code("cancelled"), 1)
        self.assertEqual(self._exit_code("expired"), 1)


class ClientTest(unittest.TestCase):
    def test_posts_to_the_cancel_endpoint(self):
        client = spark1.Spark1(token_auth="t")
        response = MagicMock(status_code=200)
        response.json.return_value = {"ai_analysis_status": "cancelled"}
        with patch.object(client, "_post_request", return_value=response) as post:
            self.assertEqual(client.cancel_ai_analysis("u-1"), (200, {"ai_analysis_status": "cancelled"}))
        self.assertTrue(post.call_args.args[0].endswith("/api/v1/scans/u-1/ai/cancel"))

    def test_non_json_and_unreachable(self):
        client = spark1.Spark1(token_auth="t")
        response = MagicMock(status_code=502)
        response.json.side_effect = ValueError("not json")
        with patch.object(client, "_post_request", return_value=response):
            self.assertEqual(client.cancel_ai_analysis("u-1"), (502, {}))
        with patch.object(client, "_post_request", side_effect=ConnectionError("down")):
            self.assertEqual(client.cancel_ai_analysis("u-1"), (None, {}))



class McpNeverRevokesTest(unittest.TestCase):
    """With run_revocations=False (the MCP analyze_report tool), analyze() doesn't run the
    client step while a revocation is approved: that step would send it."""

    def _client(self, revocation_state):
        client = MagicMock()
        ai_report = {"request_validator": {"testable": True}, "response_validator": {"status_code": 200}}
        if revocation_state:
            ai_report["revocation"] = {"state": revocation_state, "action_id": "a1"}
        client.get_scan_status.return_value = {
            "ai_analysis_status": "waiting_client",
            "report": {"uuid": "u-1", "findings": {"f1": {"id": "f1", "ai_report": ai_report}}},
        }
        client.execute_request_validators.side_effect = lambda report: report
        client.upload_responses.return_value = MagicMock(status_code=200)
        client.last_validation = {"executed": 1}
        return client

    def test_mcp_mode_sends_nothing_while_a_revocation_is_approved(self):
        for state in ("approved", "executing"):
            client = self._client(state)
            with self.subTest(state=state):
                self.assertEqual(_run(client, run_revocations=False), "revocation_pending")
                client.execute_request_validators.assert_not_called()
                client.upload_responses.assert_not_called()

    def test_mcp_mode_still_validates_when_no_revocation_is_approved(self):
        for state in (None, "available", "done"):
            client = self._client(state)
            with self.subTest(state=state):
                self.assertEqual(_run(client, run_revocations=False), "pending_verdict")
                client.execute_request_validators.assert_called_once()

    def test_cli_default_runs_the_approved_revocation(self):
        client = self._client("approved")
        self.assertEqual(_run(client), "pending_verdict")
        client.execute_request_validators.assert_called_once()

    def test_wait_stops_instead_of_polling(self):
        client = self._client("approved")
        with patch.object(scanner.spark1, "Spark1", return_value=client), \
                patch.object(scanner.time, "sleep", side_effect=AssertionError("kept polling")):
            self.assertEqual(_scanner(run_revocations=False).analyze_blocking(5), "revocation_pending")

    def test_the_mcp_tool_turns_revocations_off(self):
        from n0s1.mcp_tools import tools
        from n0s1.mcp_tools.context import ToolContext
        instance = MagicMock()
        instance.analyze.return_value = "revocation_pending"
        with patch.object(tools._scanner, "SecretScanner", return_value=instance) as ctor:
            out = tools.analyze_report("u-1", n0s1_token="t", ctx=ToolContext())
        self.assertIs(ctor.call_args.kwargs["run_revocations"], False)
        self.assertEqual(out.ai_analysis_status, "revocation_pending")
        self.assertIn("not through MCP", out.message)


if __name__ == "__main__":
    unittest.main()
