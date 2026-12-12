"""Decoders that reveal secrets hidden behind an encoding.

The scanner asks every registered decoder for the encoded blobs it recognizes in a text, decodes
them, and scans the decoded text again (decoding it once more, up to MAX_DECODE_DEPTH layers), so a
token that was base64-encoded several times, or unicode-escaped inside a base64 blob, is found.

Two kinds of layers:

* A Decoder turns a blob of text into text or bytes: base64 (bytes), escaped unicode (text),
  URL encoding (bytes), HTML encoding (text), UTF-16 read as if it were UTF-8 (bytes).
  Encodings that escape one character at a time (\\u0067, %67, &#103;) share
  EscapeSequenceDecoder: a subclass only gives the escape regex and how to unescape one.
* A Charset turns bytes into text: UTF-8, UTF-16. When a decoder returns bytes, every charset is
  tried in order and the first that gives readable text wins.

An encoding chain lists the layers that revealed a secret, outermost first, e.g.
["base64", "utf-16-le"] for base64 of UTF-16 text. UTF-8, the default charset, is left out of it.

To support a new encoding, subclass Decoder (or Charset), set `name` and, for a Decoder, `pattern`
(a regex for candidate blobs); implement `decode` (return None when the blob is not really that
encoding) and `encode` (used to build the masked text sent for analysis), then register an instance
with register_decoder / register_charset or add it to DEFAULT_DECODERS / DEFAULT_CHARSETS.
"""
MAX_DECODE_DEPTH = 10
MIN_PRINTABLE_RATIO = 0.95


def is_readable_text(text):
    """Most of text is printable: decoding random tokens or binary data gives garbage instead."""
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / len(text) >= MIN_PRINTABLE_RATIO


class Charset:
    """Bytes to text. Subclasses set name and implement decode and encode."""

    name = ""

    def decode(self, data):
        """data as text, or None when data is not valid in this charset."""
        raise NotImplementedError

    def encode(self, text):
        raise NotImplementedError


class Decoder:
    """One encoding. Subclasses set name and pattern and implement decode and encode."""

    name = ""  # its step in the encoding chain; empty to leave it out (the charset says it all)
    pattern = None  # compiled regex, or a list of them, matching candidate encoded blobs
    min_length = 20  # shorter blobs are too short to hide a token and too likely to be noise

    def decode(self, encoded):
        """The decoded text or bytes, or None when encoded is not a valid blob of this encoding."""
        raise NotImplementedError

    def encode(self, value):
        """value (text, or bytes from a charset) encoded the way decode expects to read it back."""
        raise NotImplementedError

    def _patterns(self):
        if self.pattern is None:
            return []
        return self.pattern if isinstance(self.pattern, (list, tuple)) else [self.pattern]

    def candidates(self, text):
        """(span, decoded_text, chain) for every blob in text that decodes to readable text."""
        seen = set()
        for pattern in self._patterns():
            for m in pattern.finditer(text):
                if m.end() - m.start() < self.min_length or m.span() in seen:
                    continue
                seen.add(m.span())
                try:
                    decoded = self.decode(m.group(0))
                except Exception:
                    decoded = None
                if decoded is None:
                    continue
                chain = [self.name] if self.name else []
                if isinstance(decoded, (bytes, bytearray)):
                    found = bytes_to_text(decoded)
                    if found is None:
                        continue
                    charset, decoded = found
                    if charset.name != DEFAULT_CHARSET_NAME:
                        chain.append(charset.name)
                elif not is_readable_text(decoded):
                    continue
                if chain and decoded != m.group(0):
                    yield m.span(), decoded, chain


from .charsets import Utf8Charset, Utf16Charset  # noqa: E402 (need Charset, defined above)
from .base64_decoder import Base64Decoder  # noqa: E402
from .escape_decoder import EscapeSequenceDecoder  # noqa: E402
from .unicode_escape_decoder import UnicodeEscapeDecoder  # noqa: E402
from .url_decoder import UrlDecoder  # noqa: E402
from .html_decoder import HtmlDecoder  # noqa: E402
from .utf16_decoder import Utf16TextDecoder  # noqa: E402

DEFAULT_CHARSET_NAME = Utf8Charset.name
DEFAULT_CHARSETS = [Utf8Charset(), Utf16Charset("le"), Utf16Charset("be")]
DEFAULT_DECODERS = [Base64Decoder(), UnicodeEscapeDecoder(), UrlDecoder(), HtmlDecoder(),
                    Utf16TextDecoder()]
_charsets = list(DEFAULT_CHARSETS)
_decoders = list(DEFAULT_DECODERS)


def get_decoders():
    return list(_decoders)


def register_decoder(decoder):
    if all(type(d) is not type(decoder) or d.name != decoder.name for d in _decoders):
        _decoders.append(decoder)


def set_decoders(decoders):
    """Replace the active decoders; an empty list turns decoding off."""
    _decoders[:] = list(decoders)


def get_charsets():
    return list(_charsets)


def register_charset(charset):
    if all(c.name != charset.name for c in _charsets):
        _charsets.append(charset)


def set_charsets(charsets):
    _charsets[:] = list(charsets)


def bytes_to_text(data):
    """(charset, text) for the first active charset that reads data as readable text, else None."""
    for charset in _charsets:
        try:
            text = charset.decode(data)
        except Exception:
            text = None
        if text is not None and is_readable_text(text):
            return charset, text
    return None


def file_bytes_to_text(data):
    """A file's content as text: UTF-8 (with or without a BOM), else any active charset that reads
    it, such as UTF-16 with or without a BOM. None for binary content."""
    try:
        text = data.decode("utf-8-sig")
        if "\x00" not in text:
            return text
    except UnicodeDecodeError:
        text = None
    found = bytes_to_text(data)
    if found is not None:
        return found[1]
    return text  # UTF-8 with NULs that no charset reads better: scanned as it is


def find_encoded(text):
    """(chain, span, decoded_text) for every encoded blob any active decoder finds in text."""
    for decoder in _decoders:
        for span, decoded, chain in decoder.candidates(text):
            yield chain, span, decoded


def encode_chain(text, encoding_names):
    """Re-encode text through the named layers, the outermost first in encoding_names."""
    steps = {c.name: c for c in _charsets}
    steps.update({d.name: d for d in _decoders if d.name})
    value = text
    for name in reversed(encoding_names):
        step = steps.get(name)
        if step is not None:
            value = step.encode(value)
    if isinstance(value, (bytes, bytearray)):  # bytes shown as text, one char per byte
        value = bytes(value).decode("latin-1")
    return value
