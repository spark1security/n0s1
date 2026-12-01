"""Backend phase 3: analyze expressions with HTTP calls run in a second client round.

The secret of a finding whose rule has a call-based `analyze` is kept (re-encrypted)
after validation, used once for the analysis requests, then dropped. Synthetic
`acme-*` rules keep provider-like keys out of the repo.
"""
import base64
import copy
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import scanner  # noqa: E402
from n0s1.controllers import spark1  # noqa: E402

PH = "{{N0S1_SECRET}}"
SECRET = "acme_REALVALUE0000000000000"
CALL_ANALYZE = ('let r = http.get("https://api.acme.example/tokens/" + validation.analysis.user + '
                '"?access_token=" + finding["secret"], {}); {"identity": {}}')
RULE_CALLS = {"id": "acme-token", "validate": "v", "analyze": CALL_ANALYZE}
RULE_NOCALL = {"id": "acme-token", "validate": "v", "analyze": '{"identity": {}}'}
VALIDATE_REQ = {"method": "GET", "url": f"https://api.acme.example/check?t={PH}", "headers": [],
                "params": [], "body": None, "auth": None, "notes": "", "testable": True}
ANALYZE_REQ = {"method": "GET", "url": f"https://api.acme.example/tokens/dev?access_token={PH}",
               "headers": [], "params": [], "body": None, "auth": None, "notes": "", "testable": True}


class AnalysisRoundTest(unittest.TestCase):
    def _report(self, rule, ai_report):
        sensitive = {"findings": {"f": {"id": "f", "sensitive_secret": SECRET}}}
        encrypted, raw_key = spark1.encrypt_sensitive_report(sensitive)
        self.key = base64.b64encode(raw_key).decode()
        return {"uuid": "u", "findings": {"f": {
            "id": "f", "mocked_secret": "mock", "details": {"matched_regex_config": copy.deepcopy(rule)},
            "sensitive_secret": encrypted["findings"]["f"]["sensitive_secret"],
            "ai_report": copy.deepcopy(ai_report)}}}

    def _run(self, report, key=True, text='{"ok": true}'):
        client = spark1.Spark1.__new__(spark1.Spark1)
        client.retrieve_key = MagicMock(return_value=self.key if key else None)
        client.last_key_version = None
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text=text))
        with patch.object(spark1.requests, "request", request):
            out = client.execute_request_validators(report)
        return client, request, out

    def _round1(self, rule):
        return self._report(rule, {"request_validators": [VALIDATE_REQ], "request_validator": VALIDATE_REQ})

    def test_round1_keeps_the_secret_for_a_call_based_analyze(self):
        client, _, out = self._run(self._round1(RULE_CALLS))
        f = out["findings"]["f"]
        self.assertIn("response_validators", f["ai_report"])
        self.assertIn("sensitive_secret", f)                           # re-encrypted, not dropped
        self.assertIsNotNone(client._pending_rekey)
        decrypted = spark1.decrypt_sensitive_report(copy.deepcopy(out), client._pending_rekey[1])
        self.assertEqual(decrypted["findings"]["f"]["sensitive_secret"], SECRET)

    def test_round1_drops_the_secret_without_a_call_based_analyze(self):
        client, _, out = self._run(self._round1(RULE_NOCALL))
        self.assertNotIn("sensitive_secret", out["findings"]["f"])
        self.assertIsNone(client._pending_rekey)

    def test_round2_runs_analysis_requests_then_drops_the_secret(self):
        report = self._report(RULE_CALLS, {
            "request_validators": [VALIDATE_REQ], "request_validator": VALIDATE_REQ,
            "response_validators": [{"status_code": 200}], "response_validator": {"status_code": 200},
            "verdict": {"rule_result": "valid", "leak_status": "live valid credential"},
            "analysis_requests": [ANALYZE_REQ], "analysis_state": "waiting_client"})
        client, request, out = self._run(report, text=f'[{{"id": "t1", "echo": "{SECRET}"}}]')
        self.assertEqual(request.call_args.kwargs["url"],
                         f"https://api.acme.example/tokens/dev?access_token={SECRET}")
        ai = out["findings"]["f"]["ai_report"]
        self.assertEqual(len(ai["analysis_responses"]), 1)
        self.assertIn("[REDACTED]", ai["analysis_responses"][0]["body"])
        self.assertNotIn("sensitive_secret", out["findings"]["f"])
        self.assertIsNone(client._pending_rekey)
        self.assertNotIn(SECRET, json.dumps(out))
        self.assertEqual(client.last_validation["executed"], 1)

    def test_secret_dropped_when_the_credential_is_not_valid(self):
        report = self._report(RULE_CALLS, {
            "request_validator": VALIDATE_REQ, "response_validator": {"status_code": 401},
            "verdict": {"rule_result": "invalid", "leak_status": "credential not valid"}})
        client, request, out = self._run(report)
        request.assert_not_called()
        self.assertNotIn("sensitive_secret", out["findings"]["f"])
        self.assertIsNone(client._pending_rekey)

    def test_round2_without_key_is_skipped(self):
        report = self._report(RULE_CALLS, {
            "request_validator": VALIDATE_REQ, "response_validator": {"status_code": 200},
            "verdict": {"rule_result": "valid"}, "analysis_requests": [ANALYZE_REQ]})
        client, request, out = self._run(report, key=False)
        request.assert_not_called()
        self.assertEqual(client.last_validation["skipped_no_key"], 1)
        self.assertNotIn("analysis_responses", out["findings"]["f"]["ai_report"])


class SplitCustodyRefreshTest(unittest.TestCase):
    """The local report must pick up the backend's new ai_report (analysis_requests)."""

    def test_local_target_gets_the_backends_ai_report(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "r.json")
        local = {"uuid": "u", "findings": {"f": {"id": "f", "sensitive_secret": "LOCAL-CIPHERTEXT",
                                                 "ai_report": {"request_validator": VALIDATE_REQ}}}}
        json.dump(local, open(path, "w"))
        remote_ai = {"request_validator": VALIDATE_REQ, "response_validator": {"status_code": 200},
                     "verdict": {"rule_result": "valid"}, "analysis_requests": [ANALYZE_REQ]}
        client = MagicMock()
        client.get_scan_status.return_value = {
            "ai_analysis_status": "waiting_client",
            "report": {"uuid": "u", "findings": {"f": {"id": "f", "ai_report": remote_ai}}}}
        seen = {}

        def execute(target):
            seen["ai_report"] = copy.deepcopy(target["findings"]["f"]["ai_report"])
            client.last_validation = {"executed": 1, "skipped_no_key": 0}
            return target
        client.execute_request_validators.side_effect = execute
        client.upload_responses.return_value = MagicMock(status_code=200)
        client.take_pending_rekey.return_value = None
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            scanner.SecretScanner(report_file=path, n0s1_token="t").analyze()
        self.assertEqual(seen["ai_report"]["analysis_requests"], [ANALYZE_REQ])


if __name__ == "__main__":
    unittest.main()
