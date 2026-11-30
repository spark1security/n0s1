"""execute_request_validators must never return (and so never upload) plaintext
secrets: the one-time key may decrypt them only for the requests made in that call."""
import base64
import copy
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.controllers import spark1  # noqa: E402


def _validator():
    return {"testable": True, "url": "https://api.example", "method": "GET",
            "headers": {"Authorization": "Bearer PLACEHOLDER"}}


class ValidatorSecretsTest(unittest.TestCase):
    def setUp(self):
        self.plain = {
            "tested": "PLAIN-tested-secret",
            "no_validator": "PLAIN-no-validator-secret",
            "already_done": "PLAIN-already-done-secret",
            "not_testable": "PLAIN-not-testable-secret",
        }
        sensitive = {"findings": {
            "tested": {"id": "tested", "sensitive_secret": self.plain["tested"],
                       "ai_report": {"request_validator": _validator()}},
            "no_validator": {"id": "no_validator", "sensitive_secret": self.plain["no_validator"]},
            "already_done": {"id": "already_done", "sensitive_secret": self.plain["already_done"],
                             "ai_report": {"request_validator": _validator(),
                                           "response_validator": {"status_code": 200}}},
            "not_testable": {"id": "not_testable", "sensitive_secret": self.plain["not_testable"],
                             "ai_report": {"request_validator": {"testable": False, "notes": "n/a"}}},
        }}
        encrypted, raw_key = spark1.encrypt_sensitive_report(copy.deepcopy(sensitive))
        self.key_b64 = base64.b64encode(raw_key).decode() if isinstance(raw_key, bytes) else raw_key
        self.ciphertext = {fid: f["sensitive_secret"] for fid, f in encrypted["findings"].items()}
        self.report = {"uuid": "u-1", "findings": copy.deepcopy(encrypted["findings"])}
        self.client = spark1.Spark1.__new__(spark1.Spark1)
        self.client.retrieve_key = MagicMock(return_value=self.key_b64)
        self.sent = []

    def _run(self, report=None):
        def fake_execute(req, timeout=15):
            self.sent.append(req.get("headers", {}).get("Authorization"))
            return {"status_code": 200}
        with patch.object(spark1, "_execute_request", side_effect=fake_execute):
            return self.client.execute_request_validators(report if report is not None else self.report)

    def test_no_plaintext_anywhere_in_returned_report(self):
        out = json.dumps(self._run())
        for secret in self.plain.values():
            self.assertNotIn(secret, out)

    def test_untested_findings_keep_original_ciphertext(self):
        out = self._run()["findings"]
        for fid in ("no_validator", "already_done"):
            self.assertEqual(out[fid]["sensitive_secret"], self.ciphertext[fid])

    def test_tested_findings_drop_secret_and_get_response(self):
        out = self._run()["findings"]
        for fid in ("tested", "not_testable"):
            self.assertNotIn("sensitive_secret", out[fid])
            self.assertIn("response_validator", out[fid]["ai_report"])

    def test_real_secret_is_used_for_the_request(self):
        self._run()
        self.assertEqual(self.sent, [f"Bearer {self.plain['tested']}"])

    def test_second_call_after_key_consumed_never_sees_plaintext(self):
        first = self._run()
        first["findings"]["no_validator"]["ai_report"] = {"request_validator": _validator()}
        self.client.retrieve_key = MagicMock(return_value=None)  # 410 consumed
        self.sent.clear()
        second = self._run(first)
        self.assertNotIn(self.plain["no_validator"], json.dumps(second))
        self.assertTrue(all(self.plain["no_validator"] not in (s or "") for s in self.sent))

    def test_upload_payload_has_no_plaintext(self):
        out = self._run()
        self.client._patch_request = MagicMock(return_value=MagicMock(status_code=200))
        self.client.base_url = "https://api.example"
        self.client.upload_responses("u-1", out)
        payload = json.dumps(self.client._patch_request.call_args.kwargs["json"])
        for secret in self.plain.values():
            self.assertNotIn(secret, payload)


if __name__ == "__main__":
    unittest.main()
