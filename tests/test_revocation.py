"""Backend phase 4: revoking a live credential, behind approval.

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

from n0s1 import scanner  # noqa: E402
from n0s1.controllers import spark1  # noqa: E402

PH = "{{N0S1_SECRET}}"
SECRET = "acme_REALVALUE0000000000000"
RULE = {"id": "acme-token", "validate": "v",
        "revoke": 'let r = http.delete("https://api.acme.example/token", {"Authorization": "Bearer " + finding["secret"]}); r'}
VALIDATE_REQ = {"method": "GET", "url": "https://api.acme.example/me", "headers": [["Authorization", f"Bearer {PH}"]],
                "params": [], "body": None, "auth": None, "notes": "", "testable": True}
REVOKE_REQ = {"method": "DELETE", "url": "https://api.acme.example/token",
              "headers": [["Authorization", f"Bearer {PH}"]], "params": [], "body": None, "auth": None,
              "notes": "revoke", "testable": True}


def _finding(ai_extra=None, rule=RULE):
    ai = {"request_validators": [VALIDATE_REQ], "request_validator": VALIDATE_REQ}
    ai.update(ai_extra or {})
    return {"id": "f", "mocked_secret": "mock", "details": {"matched_regex_config": copy.deepcopy(rule)},
            "ai_report": ai}


class CustodyTest(unittest.TestCase):
    def test_kept_while_revocation_is_possible(self):
        tested = {"response_validator": {"status_code": 200}}
        self.assertTrue(spark1._secret_still_needed(_finding(tested)))                       # verdict pending
        valid = dict(tested, verdict={"rule_result": "valid"})
        self.assertFalse(spark1._secret_still_needed(_finding(valid)))                       # not offered
        for state in ("available", "approved"):
            self.assertTrue(spark1._secret_still_needed(_finding(dict(valid, revocation={"state": state}))))
        sent = dict(valid, revocation={"state": "executing", "response": {"status_code": 204}})
        self.assertFalse(spark1._secret_still_needed(_finding(sent)))
        done = dict(valid, revocation={"state": "done"})
        self.assertFalse(spark1._secret_still_needed(_finding(done)))
        invalid = dict(tested, verdict={"rule_result": "invalid"})
        self.assertFalse(spark1._secret_still_needed(_finding(invalid)))

    def test_rules_without_revoke_drop_after_validation(self):
        rule = {k: v for k, v in RULE.items() if k != "revoke"}
        self.assertFalse(spark1._secret_still_needed(_finding({"response_validator": {"status_code": 200}}, rule)))


class ExecutionTest(unittest.TestCase):
    def _report(self, revocation):
        sensitive = {"findings": {"f": {"id": "f", "sensitive_secret": SECRET}}}
        encrypted, raw_key = spark1.encrypt_sensitive_report(sensitive)
        self.key = base64.b64encode(raw_key).decode()
        f = _finding({"response_validator": {"status_code": 200}, "response_validators": [{"status_code": 200}],
                      "verdict": {"rule_result": "valid"}, "revocation": revocation})
        f["sensitive_secret"] = encrypted["findings"]["f"]["sensitive_secret"]
        return {"uuid": "u", "findings": {"f": f}}

    def _run(self, report, claim_ok=True):
        client = spark1.Spark1.__new__(spark1.Spark1)
        client.base_url = ""
        client.retrieve_key = MagicMock(return_value=self.key)
        client.last_key_version = None
        client._post_request = MagicMock(return_value=MagicMock(status_code=200 if claim_ok else 409))
        responses = [MagicMock(status_code=204, headers={}, text=""),
                     MagicMock(status_code=401, headers={}, text=f'{{"echo": "{SECRET}"}}')]
        request = MagicMock(side_effect=responses)
        with patch.object(spark1.requests, "request", request):
            out = client.execute_request_validators(report)
        return client, request, out

    def test_claims_then_revokes_once_and_revalidates(self):
        report = self._report({"state": "approved", "action_id": "act-1", "request": REVOKE_REQ})
        client, request, out = self._run(report)
        claim_url = client._post_request.call_args.args[0]
        self.assertTrue(claim_url.endswith("/api/v1/scans/u/findings/f/revoke/claim"))
        self.assertEqual(client._post_request.call_args.kwargs["json"], {"action_id": "act-1"})
        calls = request.call_args_list
        self.assertEqual([(c.kwargs["method"], c.kwargs["url"]) for c in calls],
                         [("DELETE", "https://api.acme.example/token"), ("GET", "https://api.acme.example/me")])
        self.assertEqual(calls[0].kwargs["headers"], {"Authorization": f"Bearer {SECRET}"})
        rev = out["findings"]["f"]["ai_report"]["revocation"]
        self.assertEqual(rev["response"]["status_code"], 204)
        self.assertEqual(rev["revalidation_responses"][0]["status_code"], 401)
        self.assertIn("[REDACTED]", rev["revalidation_responses"][0]["body"])
        self.assertNotIn("sensitive_secret", out["findings"]["f"])                     # used, then dropped
        self.assertIsNone(client._pending_rekey)
        self.assertNotIn(SECRET, json.dumps(out))

    def test_nothing_is_sent_when_the_claim_fails(self):
        report = self._report({"state": "approved", "action_id": "act-1", "request": REVOKE_REQ})
        _client, request, out = self._run(report, claim_ok=False)
        request.assert_not_called()
        self.assertNotIn("response", out["findings"]["f"]["ai_report"]["revocation"])

    def test_available_but_not_approved_is_not_sent(self):
        report = self._report({"state": "available"})
        _client, request, out = self._run(report)
        request.assert_not_called()
        self.assertIn("sensitive_secret", out["findings"]["f"])                       # kept for a later approval


class ApprovalTest(unittest.TestCase):
    def _scanner(self, confirm):
        return scanner.SecretScanner(report_uuid="u", n0s1_token="t", revoke=["f1", "f2"],
                                     confirm_revoke=confirm)

    def test_set_accepts_a_single_finding_id_and_keeps_unset_values(self):
        s = scanner.SecretScanner(report_uuid="u", n0s1_token="t")
        self.assertEqual((s.revoke_findings, s.confirm_revoke), ([], False))
        s.set(revoke="f1")
        self.assertEqual((s.revoke_findings, s.confirm_revoke), (["f1"], False))
        s.set(confirm_revoke=True)
        self.assertEqual((s.revoke_findings, s.confirm_revoke), (["f1"], True))
        s.set(revoke=[])
        self.assertEqual(s.revoke_findings, [])

    def test_without_confirmation_only_the_warning_is_shown(self):
        client = MagicMock()
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(self._scanner(False).analyze(), "error")
        client.approve_revocation.assert_not_called()

    def test_approves_each_finding_then_continues(self):
        client = MagicMock()
        client.approve_revocation.return_value = (201, {"warning": "w"})
        client.get_scan_status.return_value = {"ai_analysis_status": "complete", "report": {"findings": {}}}
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(self._scanner(True).analyze(), "complete")
        self.assertEqual([c.args[1] for c in client.approve_revocation.call_args_list], ["f1", "f2"])
        self.assertTrue(all(c.kwargs["confirm"] for c in client.approve_revocation.call_args_list))

    def test_expired_key_reports_an_error(self):
        client = MagicMock()
        client.approve_revocation.return_value = (410, {"message": "Run a new scan"})
        with patch.object(scanner.spark1, "Spark1", return_value=client):
            self.assertEqual(self._scanner(True).analyze(), "error")

    def test_flags_parse(self):
        from n0s1 import n0s1 as cli
        with patch.object(sys, "argv", ["n0s1", "analyze", "--report-uuid", "u", "--revoke", "a", "--revoke", "b",
                                        "--confirm-revoke"]):
            args = cli.init_argparse().parse_args()
        self.assertEqual(args.revoke, ["a", "b"])
        self.assertTrue(args.confirm_revoke)


if __name__ == "__main__":
    unittest.main()
