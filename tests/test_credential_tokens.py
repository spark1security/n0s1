"""Credential placement: the CLI replaces, exactly, both {{N0S1_SECRET}} (rule path,
plan cache) and the masked example token the AI copied from mocked_secret (today's
path), and only falls back to guessing from header/param names when neither is there.

Synthetic `acme-*` rules keep provider-like keys out of the repo.
"""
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
SECRET = "acme_REALVALUE0000000000000"           # fake credential, not a real key format
EXAMPLE = "acme_0123456789abcdefghijklmn"          # the rule's public example (masked token)
CTX_KEY = "0123456789abcdef0123456789abcdef"
TOKEN_RULE = {"id": "acme-api-token", "regex": r"\bacme_[a-z0-9]{24}\b", "example": EXAMPLE}
CONTEXT_RULE = {"id": "acme-config-key", "regex": r'(?i)acme_key\s*=\s*"([a-f0-9]{32})"',
                "example": f'acme_key = "{CTX_KEY}"'}


def _req(url="https://api.acme.example/v1/me", headers=(), params=(), body=None, auth=None):
    return {"method": "GET", "url": url, "headers": [list(h) for h in headers],
            "params": [list(p) for p in params], "body": body, "auth": auth,
            "notes": "", "testable": True}


class TokensTest(unittest.TestCase):
    def test_example_token(self):
        self.assertEqual(spark1._example_token(TOKEN_RULE), EXAMPLE)
        self.assertEqual(spark1._example_token(CONTEXT_RULE), CTX_KEY)        # secret part only
        self.assertIsNone(spark1._example_token({"example": "<REDACTED>"}))
        self.assertIsNone(spark1._example_token({"example": "short"}))
        self.assertEqual(spark1._example_token({"example": "no-regex-example-value"}), "no-regex-example-value")

    def test_inline_flags_in_the_middle_compile(self):
        self.assertIsNotNone(spark1._compile_rule_regex(r"foo(?i)bar_([a-z]{8})"))


class PlacementTest(unittest.TestCase):
    def _run(self, request_validator, rule=TOKEN_RULE, request_validators=None):
        sensitive = {"findings": {"f": {"id": "f", "sensitive_secret": SECRET + "\n"}}}
        encrypted, raw_key = spark1.encrypt_sensitive_report(sensitive)
        ai_report = {"request_validator": copy.deepcopy(request_validator)}
        if request_validators is not None:
            ai_report["request_validators"] = copy.deepcopy(request_validators)
        report = {"uuid": "u", "findings": {"f": {
            "id": "f", "mocked_secret": f"see {rule.get('example', '')}",
            "sensitive_secret": encrypted["findings"]["f"]["sensitive_secret"],
            "details": {"matched_regex_config": copy.deepcopy(rule)},
            "ai_report": ai_report}}}
        client = spark1.Spark1.__new__(spark1.Spark1)
        client.retrieve_key = MagicMock(return_value=base64.b64encode(raw_key).decode())
        client.last_key_version = None
        request = MagicMock(return_value=MagicMock(status_code=200, headers={}, text="ok"))
        with patch.object(spark1.requests, "request", request):
            out = client.execute_request_validators(report)
        return request, out

    def test_example_in_a_header_the_heuristics_dont_know(self):
        request, _ = self._run(_req(headers=[("Key", EXAMPLE), ("Accept", "application/json")]))
        self.assertEqual(request.call_args.kwargs["headers"], {"Key": SECRET, "Accept": "application/json"})

    def test_example_in_the_url(self):
        request, _ = self._run(_req(url=f"https://api.acme.example/v1/check?key={EXAMPLE}"))
        self.assertEqual(request.call_args.kwargs["url"], f"https://api.acme.example/v1/check?key={SECRET}")
        self.assertEqual(request.call_args.kwargs["headers"], {})               # no guessed Authorization

    def test_context_example_keeps_the_surrounding_text(self):
        request, _ = self._run(_req(body=f'acme_key = "{CTX_KEY}"', headers=[("X-Acme", CTX_KEY)]),
                               rule=CONTEXT_RULE)
        kw = request.call_args.kwargs
        self.assertEqual(kw["data"], f'acme_key = "{SECRET}"')
        self.assertEqual(kw["headers"], {"X-Acme": SECRET})

    def test_placeholder_still_works_and_both_can_appear(self):
        request, _ = self._run(_req(headers=[("X-Key", PH), ("X-Other", EXAMPLE)]))
        self.assertEqual(request.call_args.kwargs["headers"], {"X-Key": SECRET, "X-Other": SECRET})

    def test_rule_path_list_also_uses_the_example(self):
        request, out = self._run(_req(), request_validators=[_req(headers=[("Key", EXAMPLE)]),
                                                             _req(url=f"https://api.acme.example/x?k={PH}")])
        calls = request.call_args_list
        self.assertEqual(calls[0].kwargs["headers"], {"Key": SECRET})
        self.assertEqual(calls[1].kwargs["url"], f"https://api.acme.example/x?k={SECRET}")
        self.assertEqual(len(out["findings"]["f"]["ai_report"]["response_validators"]), 2)

    def test_no_token_falls_back_to_guessing(self):
        request, _ = self._run(_req(headers=[("Authorization", "Bearer something-else")]))
        self.assertEqual(request.call_args.kwargs["headers"], {"Authorization": f"Bearer {SECRET}"})

    def test_redacted_example_falls_back_to_guessing(self):
        rule = {"id": "acme-unknown", "example": "<REDACTED>"}
        request, _ = self._run(_req(headers=[("X-API-Key", "<REDACTED>")]), rule=rule)
        self.assertEqual(request.call_args.kwargs["headers"], {"X-API-Key": SECRET})

    def test_credential_never_reaches_the_report(self):
        _, out = self._run(_req(headers=[("Key", EXAMPLE)]))
        self.assertNotIn(SECRET, json.dumps(out))


if __name__ == "__main__":
    unittest.main()
