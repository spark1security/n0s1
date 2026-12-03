"""match_regex: when several rules match, a later rule whose match overlaps and extends the
first one's secret replaces it, so a short generic rule does not truncate a longer token."""
import os
import sys
import unittest

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.scanner import match_regex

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
        # LONG first matches "tok-zzzzzzzz.99" before the SHORT secret; its overlapping match
        # further on must still be found.
        cfg = _config(_rule("short", r"tok-abcd[a-z0-9]{4}"), LONG)
        self.assertMatch(cfg, "tok-zzzzzzzz.99 then tok-abcd1234efgh.01",
                         "long", "tok-abcd1234efgh.01")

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

    def test_legacy_gitlab_pat_still_matches_gitlab_pat(self):
        example = self.rules["gitlab-pat"]["example"]
        rule, matched, *_ = match_regex(self.cfg, f"token: {example}\n")
        self.assertEqual(rule["id"], "gitlab-pat")
        self.assertEqual(matched, example)


if __name__ == "__main__":
    unittest.main()
