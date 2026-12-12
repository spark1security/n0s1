"""Decoders that reveal secrets hidden behind an encoding.

The scanner asks every registered decoder for the encoded blobs it recognizes in a text, decodes
them, and scans the decoded text again (decoding it once more, up to MAX_DECODE_DEPTH layers), so a
token that was base64-encoded several times is still found.

To support a new encoding, subclass Decoder, set `name` and `pattern` (a regex for candidate
blobs), implement `decode` (return None when the blob is not really that encoding) and `encode`
(used to build the masked text sent for analysis), then register an instance with
register_decoder or add it to DEFAULT_DECODERS.
"""
MAX_DECODE_DEPTH = 10
MIN_PRINTABLE_RATIO = 0.95


class Decoder:
    """One encoding. Subclasses set name and pattern and implement decode and encode."""

    name = ""
    pattern = None  # compiled regex, or a list of them, matching candidate encoded blobs
    min_length = 20  # shorter blobs are too short to hide a token and too likely to be noise

    def decode(self, encoded):
        """The decoded text, or None when encoded is not a valid blob of this encoding."""
        raise NotImplementedError

    def encode(self, text):
        """text encoded the way decode expects to read it back."""
        raise NotImplementedError

    def _patterns(self):
        if self.pattern is None:
            return []
        return self.pattern if isinstance(self.pattern, (list, tuple)) else [self.pattern]

    def candidates(self, text):
        """(span, decoded_text) for every blob in text that decodes to readable text."""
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
                if decoded and decoded != m.group(0) and is_readable_text(decoded):
                    yield m.span(), decoded


def is_readable_text(text):
    """Most of text is printable: decoding random tokens or binary data gives garbage instead."""
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / len(text) >= MIN_PRINTABLE_RATIO


def _bytes_to_text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


from .base64_decoder import Base64Decoder  # noqa: E402 (needs Decoder, defined above)

DEFAULT_DECODERS = [Base64Decoder()]
_decoders = list(DEFAULT_DECODERS)


def get_decoders():
    return list(_decoders)


def register_decoder(decoder):
    if all(d.name != decoder.name for d in _decoders):
        _decoders.append(decoder)


def set_decoders(decoders):
    """Replace the active decoders; an empty list turns decoding off."""
    _decoders[:] = list(decoders)


def find_encoded(text):
    """(decoder, span, decoded_text) for every encoded blob any active decoder finds in text."""
    for decoder in _decoders:
        for span, decoded in decoder.candidates(text):
            yield decoder, span, decoded


def encode_chain(text, encoding_names):
    """Re-encode text through the named encodings, the outermost first in encoding_names."""
    by_name = {d.name: d for d in _decoders}
    for name in reversed(encoding_names):
        decoder = by_name.get(name)
        if decoder is not None:
            text = decoder.encode(text)
    return text
