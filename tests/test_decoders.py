"""Secrets hidden behind an encoding (base64, UTF-16, escaped unicode, possibly nested) are
decoded and reported."""
import base64
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import decoders
from n0s1.controllers.local_filesystem_controller import read_file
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
        self.assertEqual(d.decode(b64("hello world, readable")), b"hello world, readable")
        self.assertEqual(d.decode(b64("hello world, readable").rstrip("=")), b"hello world, readable")

    def test_rejects_binary_and_invalid(self):
        d = decoders.Base64Decoder()
        self.assertEqual(list(d.candidates(base64.b64encode(random.Random(0).randbytes(300)).decode())), [])
        self.assertIsNone(d.decode("abcde"))

    def test_encode_round_trips(self):
        d = decoders.Base64Decoder()
        self.assertEqual(d.decode(d.encode("some text here!")), b"some text here!")


def unicode_escape(text):
    return "".join(f"\\u{ord(c):04x}" for c in text)


class TestCharsets(unittest.TestCase):

    def test_utf8_with_bom(self):
        self.assertEqual(decoders.bytes_to_text(b"\xef\xbb\xbfhello")[1], "hello")

    def test_utf16_with_and_without_bom(self):
        for data, name in ((TOKEN.encode("utf-16"), "utf-16-le"),
                           (TOKEN.encode("utf-16-le"), "utf-16-le"),
                           (TOKEN.encode("utf-16-be"), "utf-16-be")):
            charset, text = decoders.bytes_to_text(data)
            self.assertEqual((charset.name, text), (name, TOKEN))

    def test_utf16_needs_zero_high_bytes_without_bom(self):
        # Even-length ASCII would decode to printable CJK as UTF-16; it must not be read that way.
        self.assertIsNone(decoders.Utf16Charset("le").decode(b"abcdefgh"))


class TestUnicodeEscapeDecoder(unittest.TestCase):

    def test_forms(self):
        d = decoders.UnicodeEscapeDecoder()
        self.assertEqual(d.decode("\\u0067\\U0000006c\\u{70}"), "glp")
        self.assertEqual(d.decode("\\u0041\\ud83d\\ude00"), "A\U0001F600")

    def test_routine_escapes_are_not_decoded(self):
        self.assertIsNone(decoders.UnicodeEscapeDecoder().decode("\\u003cdiv\\u003ecaf\\u00e9"))

    def test_long_line_without_escapes_is_fast(self):
        self.assertEqual(list(decoders.UnicodeEscapeDecoder().candidates("a" * 200000)), [])


class TestUrlDecoder(unittest.TestCase):

    def test_decodes_to_bytes_and_keeps_plus(self):
        d = decoders.UrlDecoder()
        self.assertEqual(d.decode("a%2Bb+c%41%C3%A9"), b"a+b+cA\xc3\xa9")

    def test_routine_escapes_are_not_decoded(self):
        self.assertIsNone(decoders.UrlDecoder().decode("hello%20world%3C%3E"))

    def test_encode_round_trips(self):
        d = decoders.UrlDecoder()
        self.assertEqual(d.decode(d.encode("tok:é")), "tok:é".encode())


class TestHtmlDecoder(unittest.TestCase):

    def test_forms(self):
        d = decoders.HtmlDecoder()
        self.assertEqual(d.decode("&#103;&#x6C;&#112&period;"), "glp.")

    def test_routine_entities_are_not_decoded(self):
        self.assertIsNone(decoders.HtmlDecoder().decode("&lt;div&gt;caf&eacute;&amp;"))

    def test_encode_round_trips(self):
        d = decoders.HtmlDecoder()
        self.assertEqual(d.decode(d.encode("tok-é")), "tok-é")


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

    def test_unicode_escaped_secret_found(self):
        text = f'{{"token": "{unicode_escape(TOKEN[:10])}{TOKEN[10:]}"}}'
        (r,) = match_all_regex(CFG, text)
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["unicode-escape"]))
        self.assertNotIn(unicode_escape(TOKEN[:10]), r["mocked_secret"])

    def test_base64_of_utf16_secret_found(self):
        blob = base64.b64encode(f"$t = '{TOKEN}'".encode("utf-16-le")).decode()
        (r,) = match_all_regex(CFG, f"powershell -EncodedCommand {blob}")
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["base64", "utf-16-le"]))
        self.assertIn(base64.b64encode(CFG["rules"][0]["example"].encode("utf-16-le")).decode(),
                      r["mocked_secret"])

    def test_utf16_text_read_as_utf8_found(self):
        text = f"key = {TOKEN}\n".encode("utf-16-le").decode("utf-8")
        (r,) = match_all_regex(CFG, text)
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["utf-16-le"]))

    def test_base64_of_unicode_escaped_secret_found(self):
        (r,) = match_all_regex(CFG, "x " + b64(unicode_escape(TOKEN)))
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["base64", "unicode-escape"]))

    def test_url_encoded_secret_found(self):
        encoded = "".join(f"%{ord(c):02x}" for c in TOKEN[:8]) + TOKEN[8:]
        (r,) = match_all_regex(CFG, f"https://example.com/cb?state=x&token={encoded}&a=b")
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["url-encoding"]))
        self.assertNotIn(encoded, r["mocked_secret"])

    def test_url_encoded_utf16_secret_found(self):
        encoded = "".join(f"%{b:02x}" for b in TOKEN.encode("utf-16-le"))
        (r,) = match_all_regex(CFG, f"q={encoded}")
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["url-encoding", "utf-16-le"]))

    def test_html_encoded_secret_found(self):
        encoded = "".join(f"&#{ord(c)};" for c in TOKEN)
        (r,) = match_all_regex(CFG, f"<p>Your key: {encoded}</p>")
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["html-encoding"]))
        self.assertIn("".join(f"&#{ord(c)};" for c in CFG["rules"][0]["example"]), r["mocked_secret"])

    def test_html_encoded_url_encoded_secret_found(self):
        url = "".join(f"%{ord(c):02x}" for c in TOKEN)
        encoded = "".join(f"&#x{ord(c):x};" for c in url)
        (r,) = match_all_regex(CFG, f'<a href="{encoded}">x</a>')
        self.assertEqual((r["secret"], r["encoding"]), (TOKEN, ["html-encoding", "url-encoding"]))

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



class TestReadFile(unittest.TestCase):

    def _read(self, data):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
        try:
            return read_file(f.name)
        finally:
            os.unlink(f.name)

    def test_reads_utf8_utf8_bom_and_utf16(self):
        text = f"key = {TOKEN}\n"
        for data in (text.encode("utf-8"), text.encode("utf-8-sig"), text.encode("utf-16"),
                     text.encode("utf-16-le"), text.encode("utf-16-be")):
            self.assertEqual(self._read(data), text)

    def test_binary_file_is_skipped(self):
        self.assertIsNone(self._read(random.Random(1).randbytes(4096)))


if __name__ == "__main__":
    unittest.main()
