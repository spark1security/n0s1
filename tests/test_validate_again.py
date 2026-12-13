"""`n0s1 analyze --validate [FINDING_ID]`: testing a report's credentials again."""
import base64
import copy
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import n0s1 as cli  # noqa: E402
from n0s1 import scanner  # noqa: E402
from n0s1.controllers import spark1  # noqa: E402

READY = {"can_validate": True, "runs_on": "backend", "validate_until": "2026-12-19T10:00:00Z"}
STARTED = (202, {"findings": 2, "skipped": 0, "validate_until": "2026-12-19T10:00:00Z", "runs_on": "backend"})


def _client(validation=READY, answer=STARTED, statuses=("pending",), **scan):
    client = MagicMock()
    client.last_status_error = None
    replies = [{"ai_analysis_status": s, "validation": validation, "report": {"uuid": "u-1", "findings": {}}, **scan}
               for s in ("complete", *statuses)]
    client.get_scan_status.side_effect = lambda _: replies.pop(0) if len(replies) > 1 else replies[0]
    client.validate_again.return_value = answer
    return client


def _run(client, blocking=False, **kw):
    s = scanner.SecretScanner(report_uuid="u-1", n0s1_token="t", report_file="/nonexistent/r.json", **kw)
    messages = []
    s.log_message = lambda m, *a, **k: messages.append(m)
    with patch.object(scanner.spark1, "Spark1", return_value=client), patch.object(scanner.time, "sleep"):
        status = s.analyze_blocking(5) if blocking else s.analyze()
    return status, " ".join(messages)


class ArgumentTest(unittest.TestCase):
    def _findings(self, *argv):
        args = cli.init_argparse().parse_args(["analyze", "--report-uuid", "u-1", *argv])
        s = scanner.SecretScanner()
        s.set(validate=args.validate)
        return s.validate_findings

    def test_forms(self):
        self.assertIsNone(self._findings())
        self.assertEqual(self._findings("--validate"), [])
        self.assertEqual(self._findings("--validate", "f1"), ["f1"])
        self.assertEqual(self._findings("--validate", "f1", "--validate", "f2"), ["f1", "f2"])

    def test_sdk_forms(self):
        for value, expected in ((True, []), (False, None), ("f1", ["f1"]), (["f1", "f2"], ["f1", "f2"])):
            with self.subTest(value=value):
                self.assertEqual(scanner.SecretScanner(validate=value).validate_findings, expected)


class StartTest(unittest.TestCase):
    def test_starts_for_all_or_for_chosen_findings(self):
        for value, expected in ((True, []), (["f1"], ["f1"])):
            client = _client()
            status, messages = _run(client, validate=value)
            self.assertEqual(status, "pending")
            client.validate_again.assert_called_once_with("u-1", expected)
            self.assertIn("until 2026-12-19", messages)

    def test_an_empty_list_or_id_never_means_all(self):
        from_cli = cli.init_argparse().parse_args(["analyze", "--validate", ""]).validate
        for value in ([], "", [""], ["f1", ""], [None], from_cli):
            with self.subTest(value=value):
                client = _client()
                status, messages = _run(client, validate=value)
                self.assertEqual(status, "error")
                self.assertIn("no finding ID was given", messages)
                client.validate_again.assert_not_called()
                client.get_scan_status.assert_not_called()

    def test_wait_starts_only_once(self):
        client = _client(statuses=("pending", "pending_verdict", "complete"))
        self.assertEqual(_run(client, blocking=True, validate=True)[0], "complete")
        client.validate_again.assert_called_once()

    def test_not_with_cancel_or_revoke(self):
        for other in ({"cancel": True}, {"revoke": ["f1"]}):
            client = _client()
            self.assertEqual(_run(client, validate=True, **other)[0], "error")
            client.validate_again.assert_not_called()
            client.cancel_ai_analysis.assert_not_called()

    def test_refusals(self):
        for answer, text in [
            ((410, {"error": "window_closed", "message": "The time is over."}), "--ai-analysis"),
            ((409, {"error": "no_secrets", "message": "No credentials."}), "--ai-analysis"),
            ((409, {"error": "revocation_pending", "message": "A revocation is queued."}), "A revocation is queued."),
            ((404, {"error": "unknown_finding", "message": "No such finding.", "finding_ids": ["f9"]}), "f9"),
            ((403, {}), "API key"), ((None, {}), "could not reach"), ((500, {}), "500"),
        ]:
            with self.subTest(answer=answer):
                status, messages = _run(_client(answer=answer), validate=True)
                self.assertEqual(status, "error")
                self.assertIn(text, messages)

    def test_already_running_is_continued(self):
        client = _client(answer=(409, {"error": "in_progress", "message": "Busy."}), statuses=("pending_verdict",))
        status, messages = _run(client, validate=True)
        self.assertEqual(status, "pending_verdict")
        self.assertIn("already running", messages)

    def test_older_backend(self):
        client = _client(validation=None)
        status, messages = _run(client, validate=True)
        self.assertEqual(status, "error")
        self.assertIn("doesn't support", messages)
        client.validate_again.assert_not_called()

    def test_credentials_in_a_report_file_that_was_not_given(self):
        client = _client(validation={**READY, "runs_on": "cli"})
        status, messages = _run(client, validate=True)
        self.assertEqual(status, "error")
        self.assertIn("--report-file", messages)
        client.validate_again.assert_not_called()

    def test_integration_scans_are_run_by_the_backend(self):
        client = _client(statuses=("waiting_client",), integration_id="i-1")
        self.assertEqual(_run(client, validate=True)[0], "pending")
        client.execute_request_validators.assert_not_called()


def _finding(fid, secret, **validation):
    info = {"validating": False, "validate_until": "2026-12-19T10:00:00Z", "reason": "in_progress", **validation}
    return {"id": fid, "sensitive_secret": secret, "mocked_secret": "mock",
            "ai_report": {"validation": info, "verdict": {"leak_status": "credential not valid"},
                          "response_validator": {"status_code": 401},
                          "request_validator": {"testable": True, "url": "https://api.example", "method": "GET",
                                                "headers": {"Authorization": "Bearer PLACEHOLDER"}}}}


class ClientStepTest(unittest.TestCase):
    def setUp(self):
        self.client = spark1.Spark1.__new__(spark1.Spark1)
        self.client.base_url = "https://api.example"
        self.sent = []

    def _execute(self, findings):
        encrypted, raw_key = spark1.encrypt_sensitive_report(
            {"uuid": "u-1", "findings": {f["id"]: copy.deepcopy(f) for f in findings}})
        self.client.retrieve_key = MagicMock(return_value=base64.b64encode(raw_key).decode())

        def fake(req, *a, **k):
            self.sent.append(req["headers"]["Authorization"])
            return {"status_code": 200}
        with patch.object(spark1, "_execute_request", side_effect=fake):
            return self.client.execute_request_validators(encrypted)["findings"]

    def test_tests_only_the_chosen_findings_and_keeps_every_secret(self):
        chosen, other, never = (_finding("a", "SECRET-aaaa", validating=True), _finding("b", "SECRET-bbbb"),
                                _finding("c", "SECRET-cccc"))
        for f in (chosen, never):
            f["ai_report"].pop("response_validator")
            f["ai_report"].pop("verdict")
        out = self._execute([chosen, other, never])
        self.assertEqual(self.sent, ["Bearer SECRET-aaaa"])
        self.assertNotIn("response_validator", out["c"]["ai_report"])
        self.assertTrue(all(f.get("sensitive_secret") for f in out.values()))
        self.assertEqual(self.client._rekeyed_findings, ["a", "b", "c"])

    def test_the_masked_secret_is_never_tested_as_if_it_were_the_credential(self):
        lost, other = _finding("a", None, validating=True), _finding("b", "SECRET-bbbb")
        lost.pop("sensitive_secret")
        lost["ai_report"].pop("response_validator")
        out = self._execute([lost, other])
        self.assertEqual(self.sent, [])
        self.assertNotIn("response_validator", out["a"]["ai_report"])
        self.assertEqual(self.client.last_validation["skipped_no_key"], 1)

    def test_secrets_are_dropped_once_the_window_is_over(self):
        for reason, until, kept in [(None, "2026-12-19T10:00:00Z", True), ("in_progress", "2026-12-19T10:00:00Z", True),
                                    ("window_closed", "2026-12-01T10:00:00Z", False), ("no_secrets", None, False)]:
            with self.subTest(reason=reason):
                self.assertIs(spark1._secret_still_needed(_finding("a", "x", reason=reason, validate_until=until)), kept)


class KeyRetryTest(unittest.TestCase):
    """The old key is used by the time the new one is sent: losing that request loses the secrets."""

    def setUp(self):
        self.client = spark1.Spark1.__new__(spark1.Spark1)
        self.client.base_url = "https://api.example"
        self.client.last_key_version = 2
        patcher = patch.object(spark1.time, "sleep")
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def _reply(status, **body):
        return SimpleNamespace(status_code=status, json=lambda: body)

    def _upload(self, *replies):
        self.client._pending_rekey = ("u-1", "a2V5")
        self.client._patch_request = MagicMock(side_effect=replies)
        return self.client.upload_responses("u-1", {"report_key_version": 2, "findings": {}})

    def test_upload_is_sent_again_after_a_failure(self):
        r = self._upload(ConnectionError(), self._reply(502), self._reply(200))
        self.assertEqual(r.status_code, 200)
        keys = {c.kwargs["json"]["rekey"]["encrypted_key"] for c in self.client._patch_request.call_args_list}
        self.assertEqual((len(self.client._patch_request.call_args_list), keys), (3, {"a2V5"}))

    def test_a_lost_answer_counts_as_stored(self):
        r = self._upload(ConnectionError(), self._reply(409, error="stale", current_key_version=3))
        self.assertEqual(r.status_code, 200)

    def test_a_real_conflict_is_not_hidden_or_repeated(self):
        self.assertEqual(self._upload(self._reply(409, current_key_version=3)).status_code, 409)
        self.assertEqual(self.client._patch_request.call_count, 1)

    def test_gives_up(self):
        self.assertIsNone(self._upload(*[ConnectionError()] * 3))

    def test_uploads_without_a_key_are_sent_once(self):
        self.client._pending_rekey = None
        self.client._patch_request = MagicMock(return_value=self._reply(503))
        self.client.upload_responses("u-1", {"findings": {}})
        self.client._patch_request.assert_called_once()


if __name__ == "__main__":
    unittest.main()
