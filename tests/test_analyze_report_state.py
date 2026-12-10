"""`n0s1 analyze` keeps the local report file in sync with the backend.

The report is the client-side source of truth: every call refreshes the
server-owned fields (n0s1_tasks, ai_report, leak_status/leak_reason) in
--report-file, and --wait follows n0s1_tasks instead of hard-coded statuses.
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import scanner  # noqa: E402
from n0s1.controllers import spark1 as spark1_module  # noqa: E402

UUID = "30516ced-9a22-40d4-a781-d47117653a0d"
_REAL_SPARK1 = spark1_module.Spark1  # setUp patches the class; keep the real one


def _tasks(state, step=None, next_poll_after=30):
    task = {"state": state}
    if step:
        task["step"] = step
    return {"schema_version": 1, "next_poll_after": next_poll_after,
            "tasks": {"ai_validation": task}}


def _status(ai_status, state, report_findings=None, next_poll_after=30, with_tasks=True):
    report = {"uuid": UUID, "findings": report_findings or {"f1": {"id": "f1", "secret": "abc***"}}}
    data = {"report_uuid": UUID, "ai_analysis_status": ai_status, "report": report}
    if with_tasks:
        tasks = _tasks(state, ai_status, next_poll_after)
        data["n0s1_tasks"] = tasks
        report["n0s1_tasks"] = tasks
    return data


class AnalyzeReportStateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.report_path = os.path.join(self.tmp.name, "report.json")
        self.local = {
            "uuid": UUID,
            "tool": {"name": "n0s1"},
            "findings": {"f1": {"id": "f1", "secret": "abc***", "url": "https://jira/ISSUE-1",
                                "local_note": "kept"}},
        }
        self._write(self.local)
        self.client = MagicMock()
        patcher = patch.object(scanner.spark1, "Spark1", return_value=self.client)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def _write(self, report):
        with open(self.report_path, "w") as f:
            json.dump(report, f)

    def _read(self):
        with open(self.report_path) as f:
            return json.load(f)

    def _scanner(self):
        return scanner.SecretScanner(report_uuid=UUID, report_file=self.report_path, n0s1_token="tok")

    # -- every call refreshes the local report ------------------------------

    def test_in_progress_call_writes_n0s1_tasks_and_keeps_local_data(self):
        self.client.get_scan_status.return_value = _status("pending_step1_batch", "running")
        status = self._scanner().analyze()
        self.assertEqual(status, "pending_step1_batch")
        saved = self._read()
        self.assertEqual(saved["n0s1_tasks"]["tasks"]["ai_validation"]["state"], "running")
        self.assertEqual(saved["findings"]["f1"]["local_note"], "kept")
        self.assertEqual(saved["tool"], {"name": "n0s1"})

    def test_step4_batch_is_in_progress_and_updates_report(self):
        # The backend's last batch step: still running, not "nothing to do".
        self.client.get_scan_status.return_value = _status("pending_step4_batch", "running")
        self.assertEqual(self._scanner().analyze(), "pending_step4_batch")
        self.assertEqual(self._read()["n0s1_tasks"]["tasks"]["ai_validation"]["state"], "running")

    def test_scan_without_ai_analysis_is_skipped_with_a_reason(self):
        self.client.get_scan_status.return_value = _status(None, "done", with_tasks=False)
        s = self._scanner()
        with patch.object(s, "log_message") as log:
            self.assertEqual(s.analyze(), "skipped")
        self.assertIn("uploaded without AI analysis", " ".join(str(c.args[0]) for c in log.call_args_list))

    def test_backend_report_is_kept_for_mcp(self):
        data = _status("complete", "done")
        self.client.get_scan_status.return_value = data
        s = self._scanner()
        self.assertEqual(s.analyze(), "complete")
        self.assertEqual(s.backend_report, data["report"])

    def test_no_backend_report_without_a_key(self):
        s = self._scanner()
        s.n0s1_token = None
        with patch.dict(os.environ, {"N0S1_TOKEN": ""}):
            self.assertEqual(s.analyze(), "error")
        self.assertIsNone(s.backend_report)

    def test_complete_merges_verdicts_without_copying_secrets(self):
        remote_findings = {"f1": {"id": "f1", "secret": "abc***",
                                  "sensitive_secret": "PLAINTEXT-MUST-NOT-LAND",
                                  "ai_report": {"verdict": {"leak_status": "live"}},
                                  "leak_status": "live valid credential",
                                  "leak_reason": "200 OK"}}
        self.client.get_scan_status.return_value = _status("complete", "done", remote_findings,
                                                           next_poll_after=None)
        self.assertEqual(self._scanner().analyze(), "complete")
        saved = self._read()
        f1 = saved["findings"]["f1"]
        self.assertEqual(f1["ai_report"]["verdict"]["leak_status"], "live")
        self.assertEqual(f1["leak_status"], "live valid credential")
        self.assertEqual(f1["local_note"], "kept")
        self.assertNotIn("sensitive_secret", f1)
        self.assertEqual(saved["n0s1_tasks"]["tasks"]["ai_validation"]["state"], "done")

    def test_failed_state_is_recorded(self):
        data = _status("failed", "failed", next_poll_after=None)
        data["n0s1_tasks"]["tasks"]["ai_validation"]["reason_code"] = "provider_timeout"
        self.client.get_scan_status.return_value = data
        self.assertEqual(self._scanner().analyze(), "failed")
        task = self._read()["n0s1_tasks"]["tasks"]["ai_validation"]
        self.assertEqual((task["state"], task["reason_code"]), ("failed", "provider_timeout"))

    def test_older_backend_without_tasks_removes_stale_copy(self):
        stale = copy.deepcopy(self.local)
        stale["n0s1_tasks"] = _tasks("running")
        self._write(stale)
        self.client.get_scan_status.return_value = _status("pending", None, with_tasks=False)
        self._scanner().analyze()
        self.assertNotIn("n0s1_tasks", self._read())

    def test_unreadable_local_report_is_not_overwritten(self):
        with open(self.report_path, "w") as f:
            f.write("{not json")
        self.client.get_scan_status.return_value = _status("pending_step1_batch", "running")
        self._scanner().analyze()
        with open(self.report_path) as f:
            self.assertEqual(f.read(), "{not json")

    # -- waiting_client: upload without server-owned keys -------------------

    def test_waiting_client_uploads_without_n0s1_tasks_and_saves_responses(self):
        previous = copy.deepcopy(self.local)
        previous["n0s1_tasks"] = _tasks("running")  # left over from an earlier call
        self._write(previous)
        remote_findings = {"f1": {"id": "f1", "secret": "abc***",
                                  "ai_report": {"request_validator": {"url": "https://api"}}}}
        self.client.get_scan_status.return_value = _status("waiting_client", "running",
                                                           remote_findings, next_poll_after=0)

        def execute(report):
            out = copy.deepcopy(report)
            out["findings"]["f1"]["ai_report"]["response_validator"] = {"status_code": 200}
            return out
        self.client.execute_request_validators.side_effect = execute
        self.client.upload_responses.return_value = MagicMock(status_code=200)
        self.client.take_pending_rekey.return_value = None   # nothing re-encrypted

        self.assertEqual(self._scanner().analyze(), "pending_verdict")
        saved = self._read()
        self.assertEqual(saved["findings"]["f1"]["ai_report"]["response_validator"], {"status_code": 200})
        self.assertEqual(saved["findings"]["f1"]["local_note"], "kept")

    def test_waiting_client_with_unusable_key_does_not_upload(self):
        remote_findings = {"f1": {"id": "f1", "sensitive_secret": "CIPHERTEXT",
                                  "ai_report": {"request_validator": {"url": "https://api"}}}}
        self.client.get_scan_status.return_value = _status("waiting_client", "running",
                                                           remote_findings, next_poll_after=0)

        def execute(report):
            self.client.last_validation = {"executed": 0, "skipped_no_key": 1, "reencrypted": 0}
            return report
        self.client.execute_request_validators.side_effect = execute
        self.assertEqual(self._scanner().analyze(), "error")
        self.client.upload_responses.assert_not_called()

    def _split_custody_call(self, rekey_version):
        """Local report holds ciphertext (no --allow-secret-upload); backend doesn't."""
        local = copy.deepcopy(self.local)
        local["findings"]["f2"] = {"id": "f2", "sensitive_secret": "OLD-CT-2"}
        local["findings"]["f1"]["sensitive_secret"] = "OLD-CT-1"
        self._write(local)
        remote_findings = {"f1": {"id": "f1", "ai_report": {"request_validator": {"url": "https://api"}}},
                           "f2": {"id": "f2"}}
        self.client.get_scan_status.return_value = _status("waiting_client", "running",
                                                           remote_findings, next_poll_after=0)

        def execute(report):
            out = copy.deepcopy(report)
            out["findings"]["f1"].pop("sensitive_secret", None)
            out["findings"]["f1"].setdefault("ai_report", {})["response_validator"] = {"status_code": 200}
            out["findings"]["f2"]["sensitive_secret"] = "NEW-CT-2"
            self.client.last_validation = {"executed": 1, "skipped_no_key": 0, "reencrypted": 1}
            return out
        self.client.execute_request_validators.side_effect = execute
        self.client.upload_responses.return_value = MagicMock(status_code=200)
        self.client.take_pending_rekey.return_value = "NEW-KEY"
        self.client.rekey.return_value = rekey_version
        s = scanner.SecretScanner(report_file=self.report_path, n0s1_token="tok")  # no --report-uuid
        return s.analyze()

    def test_split_custody_keeps_new_ciphertext_locally_and_rekeys(self):
        self.assertEqual(self._split_custody_call(rekey_version=2), "pending_verdict")
        self.assertFalse(self.client.upload_responses.call_args.kwargs["include_secrets"])
        self.client.rekey.assert_called_once_with(UUID, "NEW-KEY")
        saved = self._read()
        self.assertEqual(saved["findings"]["f2"]["sensitive_secret"], "NEW-CT-2")
        self.assertNotIn("sensitive_secret", saved["findings"]["f1"])
        self.assertEqual(saved["report_key_version"], 2)
        self.assertNotIn("NEW-KEY", json.dumps(saved))

    def test_split_custody_rekey_failure_drops_unusable_secrets(self):
        self._split_custody_call(rekey_version=None)
        saved = self._read()
        self.assertFalse(any("sensitive_secret" in f for f in saved["findings"].values()))
        self.assertNotIn("report_key_version", saved)

    def test_backend_custody_drops_stale_local_ciphertext(self):
        local = copy.deepcopy(self.local)
        local["findings"]["f1"]["sensitive_secret"] = "OLD-CT-1"
        self._write(local)
        remote_findings = {"f1": {"id": "f1", "sensitive_secret": "SERVER-CT",
                                  "ai_report": {"request_validator": {"url": "https://api"}}}}
        self.client.get_scan_status.return_value = _status("waiting_client", "running",
                                                           remote_findings, next_poll_after=0)
        self.client.execute_request_validators.side_effect = lambda r: (
            setattr(self.client, "last_validation", {"executed": 1, "skipped_no_key": 0}) or r)
        self.client.upload_responses.return_value = MagicMock(status_code=200)
        self._scanner().analyze()
        self.assertTrue(self.client.upload_responses.call_args.kwargs["include_secrets"])
        self.assertNotIn("sensitive_secret", self._read()["findings"]["f1"])
        self.client.rekey.assert_not_called()

    def test_spark1_never_uploads_server_owned_keys(self):
        client = _REAL_SPARK1.__new__(_REAL_SPARK1)
        client.base_url = "https://api.example"
        client._patch_request = MagicMock(return_value=MagicMock(status_code=200))
        report = {"uuid": UUID, "findings": {}, "n0s1_tasks": _tasks("running")}
        client.upload_responses(UUID, report)
        sent = client._patch_request.call_args.kwargs["json"]
        self.assertNotIn("n0s1_tasks", sent)
        self.assertIn("n0s1_tasks", report)  # caller's dict untouched

    # -- --wait follows n0s1_tasks ------------------------------------------

    def test_wait_follows_server_state_and_poll_hint(self):
        self.client.get_scan_status.side_effect = [
            _status("pending_step1_batch", "running", next_poll_after=30),
            _status("pending_step4_batch", "running", next_poll_after=120),  # CLI says "skipped"
            _status("complete", "done", next_poll_after=None),
        ]
        sleeps = []
        with patch.object(scanner.time, "sleep", side_effect=sleeps.append):
            status = self._scanner().analyze_blocking(wait_minutes=60)
        self.assertEqual(status, "complete")
        self.assertEqual(sleeps, [30, 120])

    def test_wait_never_busy_loops_on_zero_hint(self):
        self.client.get_scan_status.side_effect = [
            _status("pending_verdict", "running", next_poll_after=0),
            _status("complete", "done", next_poll_after=None),
        ]
        sleeps = []
        with patch.object(scanner.time, "sleep", side_effect=sleeps.append):
            self._scanner().analyze_blocking(wait_minutes=60)
        self.assertEqual(sleeps, [scanner._MIN_POLL_SECONDS])

    def test_wait_with_older_backend_uses_fixed_interval(self):
        self.client.get_scan_status.side_effect = [
            _status("pending", None, with_tasks=False),
            _status("complete", None, with_tasks=False),
        ]
        sleeps = []
        with patch.object(scanner.time, "sleep", side_effect=sleeps.append):
            self.assertEqual(self._scanner().analyze_blocking(wait_minutes=60), "complete")
        self.assertEqual(sleeps, [30])


if __name__ == "__main__":
    unittest.main()
