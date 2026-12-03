"""match_all_regex / match_regex: every secret in a text is reported; when several rules match the
same secret, a later rule whose match captures the same token plus more replaces the earlier one, so
a short generic rule does not truncate a longer token. Reporting posts one comment per text."""
import os
import sys
import unittest

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.scanner import SecretScanner, match_all_regex, match_regex

REGEX_YAML = os.path.join(os.path.dirname(__file__), "..", "src", "n0s1", "config", "regex.yaml")


def _config(*rules, allowlist=None):
    cfg = {"rules": [{"id": rid, "regex": regex, **extra} for rid, regex, extra in rules]}
    if allowlist:
        cfg["allowlist"] = allowlist
    return cfg


def _rule(rid, regex, **extra):
    return rid, regex, extra


SHORT = _rule("short", r"tok-[a-z0-9]{8}")
LONG = _rule("long", r"tok-[a-z0-9]{8,40}\.[0-9]{2}")


class TestOverlapSelection(unittest.TestCase):

    def assertMatch(self, cfg, text, rule_id, secret):
        rule, matched, *_ = match_regex(cfg, text)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["id"], rule_id)
        self.assertEqual(matched, secret)

    def test_longer_overlapping_later_rule_replaces_earlier(self):
        self.assertMatch(_config(SHORT, LONG), "x tok-abcd1234efgh5678.01 y",
                         "long", "tok-abcd1234efgh5678.01")

    def test_shorter_later_rule_does_not_replace(self):
        self.assertMatch(_config(LONG, SHORT), "x tok-abcd1234efgh5678.01 y",
                         "long", "tok-abcd1234efgh5678.01")

    def test_equal_length_keeps_earlier_rule(self):
        cfg = _config(_rule("first", r"tok-[a-z0-9]{8}"), _rule("second", r"tok-[a-z]{4}[0-9]{4}"))
        self.assertMatch(cfg, "x tok-abcd1234 y", "first", "tok-abcd1234")

    def test_non_overlapping_later_match_does_not_replace(self):
        # The later rule's match is longer, but it is a different secret elsewhere in the text.
        cfg = _config(SHORT, _rule("other", r"key-[a-z0-9]{30}"))
        self.assertMatch(cfg, "tok-abcd1234 and key-" + "a" * 30, "short", "tok-abcd1234")

    def test_overlapping_match_found_after_unrelated_earlier_occurrence(self):
        # LONG also matches an unrelated "tok-zzzzzzzz.99" before the SHORT secret: that is a
        # second secret, and LONG's later match still extends the SHORT one.
        cfg = _config(_rule("short", r"tok-abcd[a-z0-9]{4}"), LONG)
        results = match_all_regex(cfg, "tok-zzzzzzzz.99 then tok-abcd1234efgh.01")
        self.assertEqual([(r["matched_regex_config"]["id"], r["secret"]) for r in results],
                         [("long", "tok-zzzzzzzz.99"), ("long", "tok-abcd1234efgh.01")])

    def test_context_capturing_rule_does_not_replace_same_token(self):
        # A generic rule that also matches the surrounding "api key: " text captures the same
        # token in its group, so the specific rule listed first keeps the finding.
        specific = _rule("specific", r"(PMAK-[a-f0-9]{8})")
        generic = _rule("generic", r"(?i)api key:\s*([A-Za-z0-9-]{8,})")
        self.assertMatch(_config(specific, generic), "the api key: PMAK-0123abcd",
                         "specific", "PMAK-0123abcd")

    def test_wider_group_with_same_whole_match_does_not_replace(self):
        specific = _rule("specific", r"https://([a-f0-9]{4}:[a-f0-9]{4})@host")
        generic = _rule("generic", r"(https://[a-f0-9]{4}:[a-f0-9]{4}@host)")
        self.assertMatch(_config(specific, generic), "url https://abcd:1234@host",
                         "specific", "https://abcd:1234@host")

    def test_secret_group_decides_the_token_span(self):
        # Without secretGroup the first group (a short prefix) would be the token, and the longer
        # rule would not contain it; secretGroup points at the full token instead.
        cfg = _config(SHORT, _rule("long", r"(tok)-([a-z0-9]{8,40}\.[0-9]{2})", secretGroup=2))
        self.assertMatch(cfg, "x tok-abcd1234efgh.01 y", "short", "tok-abcd1234")
        cfg = _config(SHORT, _rule("long", r"((tok)-[a-z0-9]{8,40}\.[0-9]{2})", secretGroup=1))
        self.assertMatch(cfg, "x tok-abcd1234efgh.01 y", "long", "tok-abcd1234efgh.01")

    def test_allowlisted_longer_rule_is_skipped(self):
        long_allowed = _rule("long", LONG[1], allowlists=[{"regexes": [r"tok-abcd1234efgh"]}])
        self.assertMatch(_config(SHORT, long_allowed), "x tok-abcd1234efgh.01 y",
                         "short", "tok-abcd1234")

    def test_stopword_in_longer_match_is_skipped(self):
        cfg = _config(SHORT, LONG, allowlist={"stopwords": ["example"]})
        self.assertMatch(cfg, "x tok-abcd1234example.01 y", "short", "tok-abcd1234")

    def test_snippet_and_line_number_follow_the_selected_match(self):
        text = "line one\nx tok-abcd1234efgh5678.01 y"
        rule, matched, sanitized, mocked, snippet, line_number = match_regex(
            _config(SHORT, _rule("long", LONG[1], example="tok-EXAMPLE.00")), text)
        self.assertEqual(rule["id"], "long")
        self.assertEqual(line_number, 2)
        self.assertIn("tok-EXAMPLE.00", mocked)
        self.assertNotIn(matched, mocked)
        self.assertNotIn(matched, sanitized)

    def test_no_match(self):
        self.assertEqual(match_regex(_config(SHORT, LONG), "nothing here"), (None,) * 6)


class TestAllSecrets(unittest.TestCase):

    GL = _rule("gl", r"glx-[a-z0-9]{8}", example="glx-EXAMPLE1")
    PM = _rule("pm", r"pmx-[a-z0-9]{8}", example="pmx-EXAMPLE2")
    CFG = _config(GL, PM)
    TEXT = "first glx-aaaa1111 here\nthen pmx-bbbb2222 there"

    def test_every_secret_is_reported_in_text_order(self):
        results = match_all_regex(self.CFG, self.TEXT)
        self.assertEqual([(r["matched_regex_config"]["id"], r["secret"], r["line_number"]) for r in results],
                         [("gl", "glx-aaaa1111", 1), ("pm", "pmx-bbbb2222", 2)])

    def test_match_regex_returns_the_first_secret_by_position(self):
        cfg = _config(self.PM, self.GL)  # pm rule listed first
        rule, secret, *_ = match_regex(cfg, self.TEXT)
        self.assertEqual((rule["id"], secret), ("gl", "glx-aaaa1111"))

    def test_masked_and_redacted_texts_hide_every_secret(self):
        for r in match_all_regex(self.CFG, self.TEXT):
            with self.subTest(secret=r["secret"]):
                for secret in ("glx-aaaa1111", "pmx-bbbb2222"):
                    self.assertNotIn(secret, r["mocked_secret"])
                    self.assertNotIn(secret, r["sanitized_secret"])
                self.assertEqual(r["mocked_secret"],
                                 "first glx-EXAMPLE1 here\nthen pmx-EXAMPLE2 there")

    def test_redacted_window_hides_a_nearby_secret(self):
        results = match_all_regex(self.CFG, "glx-aaaa1111 pmx-bbbb2222")
        self.assertEqual([r["sanitized_secret"] for r in results], ["<REDACTED> <REDACTED>"] * 2)

    def test_long_text_masks_a_window_around_each_secret(self):
        text = "glx-aaaa1111" + "x" * 20000 + "pmx-bbbb2222"
        first, second = match_all_regex(self.CFG, text)
        self.assertTrue(first["mocked_secret"].startswith("glx-EXAMPLE1"))
        self.assertTrue(second["mocked_secret"].endswith("pmx-EXAMPLE2"))
        self.assertLess(len(first["mocked_secret"]), 10000)

    def test_repeated_secret_is_reported_once_and_masked_everywhere(self):
        results = match_all_regex(self.CFG, "glx-aaaa1111 and again glx-aaaa1111")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["mocked_secret"], "glx-EXAMPLE1 and again glx-EXAMPLE1")

    def test_global_allowlist_suppresses_all_secrets(self):
        cfg = dict(self.CFG, allowlist={"regexes": [r"first"]})
        self.assertEqual(match_all_regex(cfg, self.TEXT), [])

    def test_per_rule_allowlist_suppresses_only_that_rule(self):
        cfg = _config(_rule("gl", r"glx-[a-z0-9]{8}", allowlists=[{"regexes": [r"first"]}]),
                      self.PM)
        self.assertEqual([r["matched_regex_config"]["id"] for r in match_all_regex(cfg, self.TEXT)], ["pm"])


class _FakeController:
    def __init__(self, name="Jira"):
        self.name, self.comments = name, []

    def get_name(self):
        return self.name

    def post_comment(self, issue_id, comment):
        self.comments.append((issue_id, comment))
        return True


class TestCombinedComment(unittest.TestCase):

    def _scanner(self, post_comment):
        scanner = SecretScanner.__new__(SecretScanner)
        scanner.controller = _FakeController()
        scanner.cfg = {"comment_params": {"message_template": "Leak found:\n{finding_info}"}}
        scanner.report_json = {"findings": {}}
        scanner.report_sensitive_json = None
        scanner.raw_chars_scanned = 0
        scanner.log_message = lambda *a, **k: None
        return scanner

    def _scan(self, post_comment):
        scanner = self._scanner(post_comment)
        ticket = {"issue_id": "T-1", "url": "https://tracker/T-1", "ticket": {}}
        scanner.scan_text_and_report_leaks(TestAllSecrets.TEXT, "description", TestAllSecrets.CFG,
                                           {"post_comment": post_comment}, ticket)
        return scanner

    def test_one_finding_per_secret(self):
        scanner = self._scan(post_comment=False)
        findings = scanner.report_json["findings"].values()
        self.assertEqual(sorted(f["details"]["matched_regex_config"]["id"] for f in findings), ["gl", "pm"])
        self.assertEqual(scanner.controller.comments, [])
        sensitive = sorted(f["sensitive_secret"] for f in scanner.report_sensitive_json["findings"].values())
        self.assertEqual(sensitive, ["glx-aaaa1111", "pmx-bbbb2222"])

    def test_single_comment_lists_every_secret(self):
        scanner = self._scan(post_comment=True)
        self.assertEqual(len(scanner.controller.comments), 1)
        issue_id, comment = scanner.controller.comments[0]
        self.assertEqual(issue_id, "T-1")
        self.assertIn("ID:[gl]", comment)
        self.assertIn("ID:[pm]", comment)
        self.assertNotIn("glx-aaaa1111", comment)
        self.assertNotIn("pmx-bbbb2222", comment)

    def test_no_secret_no_comment(self):
        scanner = self._scanner(post_comment=True)
        scanner.scan_text_and_report_leaks("nothing here", "description", TestAllSecrets.CFG,
                                           {"post_comment": True}, {"issue_id": "T-2", "url": "u", "ticket": {}})
        self.assertEqual(scanner.controller.comments, [])
        self.assertEqual(scanner.report_json["findings"], {})


class TestOverlapSelectionWithRuleset(unittest.TestCase):
    """The shipped ruleset lists gitlab-pat (glpat- plus 20 chars) before the routable formats."""

    @classmethod
    def setUpClass(cls):
        with open(REGEX_YAML) as f:
            cls.cfg = yaml.safe_load(f)
        cls.rules = {r["id"]: r for r in cls.cfg["rules"]}

    def test_gitlab_routable_tokens_are_not_truncated(self):
        for rule_id in ("gitlab-pat-routable", "gitlab-pat-routable-versioned"):
            with self.subTest(rule_id=rule_id):
                example = self.rules[rule_id]["example"]
                rule, matched, *_ = match_regex(self.cfg, f"token: {example}\n")
                self.assertEqual(rule["id"], rule_id)
                self.assertEqual(matched, example)

    def test_gitlab_pat_and_postman_key_in_one_text(self):
        text = (f"PAT: {self.rules['gitlab-pat-routable-versioned']['example']}\n"
                f"API key: {self.rules['postman-api-token']['example']}\n")
        ids = [r["matched_regex_config"]["id"] for r in match_all_regex(self.cfg, text)]
        self.assertEqual(ids, ["gitlab-pat-routable-versioned", "postman-api-token"])

    def test_legacy_gitlab_pat_still_matches_gitlab_pat(self):
        example = self.rules["gitlab-pat"]["example"]
        rule, matched, *_ = match_regex(self.cfg, f"token: {example}\n")
        self.assertEqual(rule["id"], "gitlab-pat")
        self.assertEqual(matched, example)


if __name__ == "__main__":
    unittest.main()
