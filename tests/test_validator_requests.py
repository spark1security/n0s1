"""Request validators: credential injection for both header/param formats, and
no credential echo in what gets stored, uploaded or sent to the AI.

Regression for a Postman finding: the validator used [["X-Api-Key", ...]] pairs
(HttpRequest schema v2), the CLI dropped them and fell back to
`Authorization: Bearer <secret>\\n`, requests rejected the newline, and the
exception text (with the real key) was stored in response_validator.error.
"""
import base64
import copy
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.controllers import spark1  # noqa: E402

SECRET = "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01"
POSTMAN_VALIDATOR = {
    "auth": None, "body": None, "method": "GET", "testable": True,
    "url": "https://api.getpostman.com/me",
    "headers": [["X-Api-Key", "PMAK-placeholder-from-mocked-secret"]],
    "params": [],
}


class InjectCredTest(unittest.TestCase):
    def test_pairs_header_keeps_its_name(self):
        req = spark1._inject_cred(POSTMAN_VALIDATOR, SECRET)
        self.assertEqual(req["headers"], {"X-Api-Key": SECRET})
        self.assertNotIn("Authorization", req["headers"])

    def test_trailing_newline_is_stripped(self):
        req = spark1._inject_cred(POSTMAN_VALIDATOR, SECRET + "\n")
        self.assertEqual(req["headers"]["X-Api-Key"], SECRET)

    def test_dict_headers_still_work(self):
        req = spark1._inject_cred({"headers": {"Authorization": "Bearer x"}}, SECRET)
        self.assertEqual(req["headers"]["Authorization"], f"Bearer {SECRET}")

    def test_pairs_authorization_header(self):
        req = spark1._inject_cred({"headers": [["authorization", "token x"]]}, SECRET)
        self.assertEqual(req["headers"], {"authorization": f"Token {SECRET}"})  # scheme names are case-insensitive

    def test_pairs_query_param(self):
        req = spark1._inject_cred({"headers": [], "params": [["api_key", "x"], ["page", "1"]]}, SECRET)
        self.assertEqual(req["params"], {"api_key": SECRET, "page": "1"})
        self.assertNotIn("Authorization", req["headers"])

    def test_other_headers_are_kept(self):
        req = spark1._inject_cred({"headers": [["Accept", "application/json"], ["X-API-KEY", "x"]]}, SECRET)
        self.assertEqual(req["headers"], {"Accept": "application/json", "X-API-KEY": SECRET})

    def test_basic_auth(self):
        req = spark1._inject_cred({"auth": ["user", "x"]}, SECRET + "\n")
        self.assertEqual(req["auth"], ("user", SECRET))

    def test_input_is_not_mutated(self):
        original = copy.deepcopy(POSTMAN_VALIDATOR)
        spark1._inject_cred(POSTMAN_VALIDATOR, SECRET)
        self.assertEqual(POSTMAN_VALIDATOR, original)


class ExecuteRequestTest(unittest.TestCase):
    def test_pairs_are_sent_as_headers_and_params(self):
        with patch.object(spark1.requests, "request") as request:
            request.return_value = MagicMock(status_code=200, headers={}, text="{}")
            spark1._execute_request({"method": "GET", "url": "https://x",
                                     "headers": [["X-Api-Key", SECRET]], "params": [["a", "1"]]})
        kwargs = request.call_args.kwargs
        self.assertEqual(kwargs["headers"], {"X-Api-Key": SECRET})
        self.assertEqual(kwargs["params"], {"a": "1"})

    def test_exception_text_never_contains_the_credential(self):
        req = {"method": "GET", "url": "https://x", "headers": {"Authorization": f"Bearer {SECRET}\n"}}
        err = requests.exceptions.InvalidHeader(f"Invalid header value b'Bearer {SECRET}\\n'")
        with patch.object(spark1.requests, "request", side_effect=err):
            resp = spark1._execute_request(req)
        self.assertNotIn(SECRET, json.dumps(resp))
        self.assertIn("[REDACTED]", resp["error"])
        self.assertIn("Bearer", resp["error"])  # scheme word isn't redacted

    def test_basic_auth_password_redacted_from_errors(self):
        req = {"method": "GET", "url": "https://x", "auth": ["user", SECRET]}
        with patch.object(spark1.requests, "request", side_effect=ValueError(f"bad auth {SECRET}")):
            resp = spark1._execute_request(req)
        self.assertNotIn(SECRET, resp["error"])


class ValidatorEndToEndTest(unittest.TestCase):
    """The Postman case through execute_request_validators with a real encrypted secret."""

    def setUp(self):
        sensitive = {"findings": {"f": {"id": "f", "sensitive_secret": SECRET + "\n"}}}
        encrypted, raw_key = spark1.encrypt_sensitive_report(sensitive)
        self.report = {"uuid": "u", "findings": {"f": {
            "id": "f", "mocked_secret": "PMAK-mocked",
            "sensitive_secret": encrypted["findings"]["f"]["sensitive_secret"],
            "ai_report": {"request_validator": copy.deepcopy(POSTMAN_VALIDATOR)}}}}
        self.client = spark1.Spark1.__new__(spark1.Spark1)
        self.client.retrieve_key = MagicMock(return_value=base64.b64encode(raw_key).decode())
        self.client.last_key_version = None

    def _run(self, request_mock):
        with patch.object(spark1.requests, "request", request_mock):
            return self.client.execute_request_validators(self.report)

    def test_sends_x_api_key_without_newline(self):
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text='{"user": {}}'))
        self._run(request)
        self.assertEqual(request.call_args.kwargs["headers"], {"X-Api-Key": SECRET})

    def test_credential_echoed_by_the_api_is_redacted(self):
        echo = MagicMock(status_code=401, headers={"X-Debug-Key": SECRET},
                         text=f'{{"error": "invalid key {SECRET}"}}')
        out = self._run(MagicMock(return_value=echo))
        self.assertNotIn(SECRET, json.dumps(out))
        resp = out["findings"]["f"]["ai_report"]["response_validator"]
        self.assertEqual(resp["status_code"], 401)
        self.assertIn("[REDACTED]", resp["body"])

    def test_failure_error_is_redacted(self):
        err = requests.exceptions.InvalidHeader(f"Invalid header value b'{SECRET}\\n'")
        out = self._run(MagicMock(side_effect=err))
        self.assertNotIn(SECRET, json.dumps(out))


if __name__ == "__main__":
    unittest.main()
