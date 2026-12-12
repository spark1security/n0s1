from .escape_decoder import EscapeSequenceDecoder


class UnicodeEscapeDecoder(EscapeSequenceDecoder):
    """Escaped unicode: \\u0067 (JSON, Java, JS, Python), \\U00000067 (Python, C) and \\u{67}
    (JS, Rust, Swift). Surrogate pairs (\\ud83d\\ude00) are joined."""

    name = "unicode-escape"
    escape = r"\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\u\{[0-9a-fA-F]{1,6}\}"
    plain = r"[^\s\"'`\\]"

    def unescape(self, sequence):
        code = int(sequence[2:].strip("{}"), 16)
        return chr(code) if code <= 0x10FFFF else None

    def unescape_run(self, run):
        text = super().unescape_run(run)
        try:  # join surrogate pairs left as two separate characters
            return text.encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeError:
            return text

    def encode(self, value):
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8", "replace")
        return "".join(f"\\u{ord(c):04x}" if ord(c) <= 0xFFFF else f"\\U{ord(c):08x}" for c in value)
