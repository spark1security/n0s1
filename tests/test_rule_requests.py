"""Rule path (backend design §4.5): run every request in ai_report.request_validators,
with {{N0S1_SECRET}} replaced exactly by the credential."""
import base64
import copy
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.controllers import spark1  # noqa: E402

PH = "{{N0S1_SECRET}}"
SECRET = "AIzaFAKE-test-credential-value-000000"  # fake; not a real key format


def _req(url, headers=(), params=(), body=None, auth=None, method="GET"):
    return {"method": method, "url": url, "headers": [list(h) for h in headers],
            "params": [list(p) for p in params], "body": body, "auth": auth,
            "notes": "", "testable": True}


GCP_PLAN = [
    _req(f"https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig?key={PH}"),
    _req(f"https://generativelanguage.googleapis.com/v1beta/models?key={PH}"),
]


class RuleRequestsTest(unittest.TestCase):
    def setUp(self):
        sensitive = {"findings": {"g": {"id": "g", "sensitive_secret": SECRET + "\n"}}}
        encrypted, raw_key = spark1.encrypt_sensitive_report(sensitive)
        self.report = {"uuid": "u", "findings": {"g": {
            "id": "g", "mocked_secret": "AIza****",
            "sensitive_secret": encrypted["findings"]["g"]["sensitive_secret"],
            "ai_report": {
                "validation_source": "rule",
                "request_validators": copy.deepcopy(GCP_PLAN),
                # compat copy for older CLIs (mocked secret in place of the placeholder)
                "request_validator": spark1._fill_placeholder(GCP_PLAN[0], "AIza****"),
            }}}}
        self.client = spark1.Spark1.__new__(spark1.Spark1)
        self.client.retrieve_key = MagicMock(return_value=base64.b64encode(raw_key).decode())
        self.client.last_key_version = None

    def _run(self, request_mock):
        with patch.object(spark1.requests, "request", request_mock):
            return self.client.execute_request_validators(self.report)

    def test_runs_every_request_in_order_with_the_real_secret(self):
        request = MagicMock(side_effect=[
            MagicMock(status_code=400, headers={}, text="{}"),
            MagicMock(status_code=200, headers={}, text='{"models": []}'),
        ])
        out = self._run(request)
        urls = [c.kwargs["url"] for c in request.call_args_list]
        self.assertEqual(urls, [GCP_PLAN[0]["url"].replace(PH, SECRET), GCP_PLAN[1]["url"].replace(PH, SECRET)])
        ai = out["findings"]["g"]["ai_report"]
        self.assertEqual([r["status_code"] for r in ai["response_validators"]], [400, 200])
        self.assertEqual(ai["response_validator"]["status_code"], 400)
        self.assertNotIn(SECRET, json.dumps(out))
        self.assertNotIn("sensitive_secret", out["findings"]["g"])

    def test_placeholder_in_headers_params_body_and_auth(self):
        self.report["findings"]["g"]["ai_report"]["request_validators"] = [
            _req("https://api.example/x", headers=[("X-Key", PH)], params=[("token", PH)],
                 body=json.dumps({"k": PH}), auth=["user", PH], method="POST")]
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text="ok"))
        self._run(request)
        kw = request.call_args.kwargs
        self.assertEqual(kw["headers"], {"X-Key": SECRET})
        self.assertEqual(kw["params"], {"token": SECRET})
        self.assertEqual(kw["data"], json.dumps({"k": SECRET}))
        self.assertEqual(kw["auth"], ["user", SECRET])

    def test_secret_in_url_is_redacted_from_errors(self):
        err = ConnectionError(f"Max retries exceeded with url: /v3/getProjectConfig?key={SECRET}")
        out = self._run(MagicMock(side_effect=err))
        self.assertNotIn(SECRET, json.dumps(out))
        self.assertIn("[REDACTED]", out["findings"]["g"]["ai_report"]["response_validators"][0]["error"])

    def test_template_without_placeholder_uses_injection_heuristics(self):
        self.report["findings"]["g"]["ai_report"]["request_validators"] = [
            _req("https://api.example/me", headers=[("Authorization", "Bearer x")])]
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text="ok"))
        self._run(request)
        self.assertEqual(request.call_args.kwargs["headers"], {"Authorization": f"Bearer {SECRET}"})

    def test_without_request_validators_runs_the_single_request_as_today(self):
        ai = self.report["findings"]["g"]["ai_report"]
        ai.pop("request_validators")
        ai["request_validator"] = _req("https://api.example/me", headers=[("Authorization", "Bearer x")])
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text="ok"))
        out = self._run(request)
        self.assertEqual(request.call_count, 1)
        self.assertNotIn("response_validators", out["findings"]["g"]["ai_report"])


class BodyLimitTest(unittest.TestCase):
    """Backend design Q9: findings whose rule has `analyze` keep up to 16 KB of each body."""

    def _run(self, rule_config):
        big = "x" * 20000
        report = {"uuid": "u", "findings": {"f": {
            "id": "f", "mocked_secret": "mock-value-0000",
            "details": {"matched_regex_config": rule_config},
            "ai_report": {"request_validators": [{"method": "GET", "url": f"https://api.example/x?k={PH}",
                                                  "headers": [], "params": [], "body": None, "auth": None,
                                                  "notes": "", "testable": True}],
                          "request_validator": {"method": "GET", "url": "https://api.example/x",
                                                "testable": True}}}}}
        client = spark1.Spark1.__new__(spark1.Spark1)
        client.retrieve_key = MagicMock(return_value=None)
        with patch.object(spark1.requests, "request",
                          MagicMock(return_value=MagicMock(status_code=200, headers={}, text=big))):
            out = client.execute_request_validators(report)
        return len(out["findings"]["f"]["ai_report"]["response_validators"][0]["body"])

    def test_analyze_rule_keeps_16kb(self):
        self.assertEqual(self._run({"id": "r", "validate": "v", "analyze": "a"}), 16384)

    def test_other_rules_keep_2000_characters(self):
        self.assertEqual(self._run({"id": "r", "validate": "v"}), 2000)


if __name__ == "__main__":
    unittest.main()
