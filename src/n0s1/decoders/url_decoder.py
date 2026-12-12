import urllib.parse

from .escape_decoder import EscapeSequenceDecoder


class UrlDecoder(EscapeSequenceDecoder):
    """URL (percent) encoding: %67%6c%70... Decodes to bytes, so multi-byte UTF-8 sequences
    (%C3%A9) and UTF-16 (%67%00%6c%00) are read by the charsets. '+' stays '+': it is a token
    character far more often than a form-encoded space."""

    name = "url-encoding"
    escape = r"%[0-9a-fA-F]{2}"
    plain = r"[^\s\"'`%<>]"

    def unescape(self, sequence):
        return chr(int(sequence[1:], 16))

    def unescape_run(self, run):
        return urllib.parse.unquote_to_bytes(run)

    def encode(self, value):
        if isinstance(value, str):
            value = value.encode("utf-8")
        return "".join(f"%{b:02X}" for b in value)
