"""Secrets hidden behind an encoding (base64, possibly nested) are decoded and reported."""
import base64
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import decoders
from unittest import mock

from n0s1.scanner import SecretScanner, match_all_regex

TOKEN = "tok-" + "abcd1234" * 3
CFG = {"rules": [{"id": "tok", "regex": r"tok-[a-z0-9]{24}", "example": "tok-" + "x" * 24},
                 {"id": "pm", "regex": r"pmx-[a-z0-9]{8}", "example": "pmx-xxxxxxxx"}]}


def b64(text, times=1, urlsafe=False):
    for _ in range(times):
        enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
        text = enc(text.encode()).decode()
    return text


class TestBase64Decoder(unittest.TestCase):

    def test_decodes_padded_and_unpadded(self):
        d = decoders.Base64Decoder()
        self.assertEqual(d.decode(b64("hello world, readable")), "hello world, readable")
        self.assertEqual(d.decode(b64("hello world, readable").rstrip("=")), "hello world, readable")

    def test_rejects_binary_and_invalid(self):
        d = decoders.Base64Decoder()
        self.assertEqual(list(d.candidates(base64.b64encode(random.Random(0).randbytes(300)).decode())), [])
        self.assertIsNone(d.decode("abcde"))

    def test_encode_round_trips(self):
        d = decoders.Base64Decoder()
        self.assertEqual(d.decode(d.encode("some text here!")), "some text here!")


class TestEncodedSecrets(unittest.TestCase):

    def test_plain_secret_unchanged(self):
        (r,) = match_all_regex(CFG, f"key: {TOKEN}")
        self.assertEqual(r["secret"], TOKEN)
        self.assertEqual(r["encoding"], [])

    def test_base64_secret_found(self):
        (r,) = match_all_regex(CFG, f"line1\nPAT: {b64(TOKEN)}\n")
        self.assertEqual(r["secret"], TOKEN)
        self.assertEqual(r["encoding"], ["base64"])
        self.assertEqual(r["line_number"], 2)

    def test_nested_base64_secret_found(self):
        (r,) = match_all_regex(CFG, f"PAT: {b64(TOKEN + chr(10), times=4)}")
        self.assertEqual(r["secret"], TOKEN)
        self.assertEqual(r["encoding"], ["base64"] * 4)

    def test_urlsafe_base64_secret_found(self):
        text = "?x" * 30 + TOKEN  # forces '-'/'_' into the url-safe encoding
        (r,) = match_all_regex(CFG, f"v={b64(text, urlsafe=True)}")
        self.assertEqual(r["secret"], TOKEN)

    def test_encoded_and_plain_secrets_both_reported(self):
        results = match_all_regex(CFG, f"a {b64(TOKEN)} b pmx-abcd1234")
        self.assertEqual({r["secret"] for r in results}, {TOKEN, "pmx-abcd1234"})

    def test_two_secrets_in_one_blob(self):
        results = match_all_regex(CFG, "blob " + b64(f"{TOKEN} and pmx-abcd1234"))
        self.assertEqual({r["secret"] for r in results}, {TOKEN, "pmx-abcd1234"})
        # Both share the blob's sanitized text, yet each is recorded as its own finding.
        scanner = SecretScanner.__new__(SecretScanner)
        scanner.report_json, scanner.report_sensitive_json = {"findings": {}}, {"findings": {}}
        scanner.controller = mock.Mock(**{"get_name.return_value": "LocalFilesystem"})
        scanner.log_message = lambda *a, **k: None
        for r in results:
            r["ticket_data"] = {"url": "file.txt"}
            scanner._record_finding(r)
        findings = list(scanner.report_json["findings"].values())
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["details"]["encoding"] for f in findings], [["base64"], ["base64"]])

    def test_masked_and_redacted_texts_hide_the_blob(self):
        blob = b64(TOKEN, times=2)
        (r,) = match_all_regex(CFG, f"PAT: {blob} end")
        for field in ("mocked_secret", "sanitized_secret"):
            self.assertNotIn(blob, r[field])
            self.assertNotIn(TOKEN, r[field])
        self.assertIn(b64("tok-" + "x" * 24, times=2), r["mocked_secret"])

    def test_same_secret_plain_and_encoded_reported_once(self):
        results = match_all_regex(CFG, f"{TOKEN} {b64(TOKEN)}")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["encoding"], [])

    def test_global_allowlist_applies_to_decoded_text(self):
        cfg = dict(CFG, allowlist={"regexes": [r"tok-abcd"]})
        self.assertEqual(match_all_regex(cfg, f"PAT: {b64(TOKEN)}"), [])

    def test_decoding_can_be_turned_off(self):
        try:
            decoders.set_decoders([])
            self.assertEqual(match_all_regex(CFG, f"PAT: {b64(TOKEN)}"), [])
        finally:
            decoders.set_decoders(decoders.DEFAULT_DECODERS)


if __name__ == "__main__":
    unittest.main()
