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
        self.client.last_key_version = None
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

    def _decrypt_with_pending_key(self, report):
        _, key_b64 = self.client._pending_rekey
        return spark1.decrypt_sensitive_report(copy.deepcopy(report), key_b64)

    def test_untested_findings_are_reencrypted_under_a_new_key(self):
        out = self._run()
        self.assertNotEqual(out["findings"]["no_validator"]["sensitive_secret"], self.ciphertext["no_validator"])
        decrypted = self._decrypt_with_pending_key(out)["findings"]
        self.assertEqual(decrypted["no_validator"]["sensitive_secret"], self.plain["no_validator"])
        self.assertEqual(self.client.last_validation["reencrypted"], 1)

    def test_already_tested_secret_is_dropped(self):
        # Validated in an earlier call and its rule has no call-based analyze: no longer needed.
        out = self._run()
        self.assertNotIn("sensitive_secret", out["findings"]["already_done"])

    def test_new_key_is_not_in_the_report(self):
        out = self._run()
        self.assertNotIn(self.client._pending_rekey[1], json.dumps(out))

    def test_upload_sends_new_key_once(self):
        out = self._run()
        _, key_b64 = self.client._pending_rekey
        self.client.base_url = "https://api.example"
        self.client._patch_request = MagicMock(return_value=MagicMock(status_code=200))
        self.client.upload_responses("u-1", out)
        self.assertEqual(self.client._patch_request.call_args.kwargs["json"]["rekey"],
                         {"encrypted_key": key_b64, "finding_ids": ["no_validator"]})
        self.assertIsNone(self.client._pending_rekey)
        self.client.upload_responses("u-1", out)
        self.assertNotIn("rekey", self.client._patch_request.call_args.kwargs["json"])

    def test_rekey_is_bound_to_its_report(self):
        out = self._run()
        self.client.base_url = "https://api.example"
        self.client._patch_request = MagicMock(return_value=MagicMock(status_code=200))
        self.client.upload_responses("another-report", out)
        self.assertNotIn("rekey", self.client._patch_request.call_args.kwargs["json"])

    def test_no_rekey_when_no_secret_is_still_needed(self):
        for fid in ("no_validator", "already_done"):
            self.report["findings"][fid].pop("sensitive_secret")
        self._run()
        self.assertIsNone(self.client._pending_rekey)

    def test_second_call_with_new_key_can_use_the_secret(self):
        first = self._run()
        _, new_key = self.client._pending_rekey
        first["findings"]["no_validator"]["ai_report"] = {"request_validator": _validator()}
        self.client.retrieve_key = MagicMock(return_value=new_key)
        self.sent.clear()
        second = self._run(first)
        self.assertEqual(self.sent, [f"Bearer {self.plain['no_validator']}"])
        self.assertNotIn(self.plain["no_validator"], json.dumps(second))

    def test_consumed_key_skips_findings_instead_of_sending_ciphertext(self):
        self.client.retrieve_key = MagicMock(return_value=None)  # 410 consumed / expired
        out = self._run()
        self.assertEqual(self.sent, [])  # nothing sent: no ciphertext, no masked secret
        self.assertEqual(self.client.last_validation["skipped_no_key"], 1)
        self.assertNotIn("response_validator", out["findings"]["tested"]["ai_report"])
        self.assertIsNone(self.client._pending_rekey)

    def test_key_version_mismatch_is_not_decrypted(self):
        self.report["report_key_version"] = 1

        def retrieve(_uuid):
            self.client.last_key_version = 2
            return self.key_b64
        self.client.retrieve_key = MagicMock(side_effect=retrieve)
        self._run()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.client.last_validation["skipped_no_key"], 1)

    def test_split_custody_upload_sends_no_secret_and_no_key(self):
        out = self._run()
        self.client.base_url = "https://api.example"
        self.client._patch_request = MagicMock(return_value=MagicMock(status_code=200))
        self.client.upload_responses("u-1", out, include_secrets=False)
        payload = self.client._patch_request.call_args.kwargs["json"]
        self.assertNotIn("rekey", payload)
        self.assertFalse(any("sensitive_secret" in f for f in payload["findings"].values()))
        self.assertTrue(out["findings"]["no_validator"].get("sensitive_secret"))  # caller's copy keeps it
        self.assertIsNotNone(self.client.take_pending_rekey("u-1"))               # key left for /rekey

    def test_rekey_posts_new_key_and_returns_version(self):
        self.client.base_url = "https://api.example"
        self.client._post_request = MagicMock(return_value=MagicMock(
            status_code=201, json=MagicMock(return_value={"key_version": 3})))
        self.assertEqual(self.client.rekey("u-1", "a2V5"), 3)
        url = self.client._post_request.call_args.args[0]
        self.assertTrue(url.endswith("/api/v1/scans/u-1/rekey"))
        self.assertEqual(self.client._post_request.call_args.kwargs["json"], {"encrypted_key": "a2V5"})

    def test_findings_without_secrets_still_use_mocked_secret(self):
        report = {"uuid": "u-2", "findings": {
            "m": {"id": "m", "mocked_secret": "mock-123",
                  "ai_report": {"request_validator": _validator()}}}}
        self.client.retrieve_key = MagicMock(side_effect=AssertionError("no key needed"))
        self._run(report)
        self.assertEqual(self.sent, ["Bearer mock-123"])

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
