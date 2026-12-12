import re

from . import Decoder

# Characters tokens are made of. Escapes of anything else (<, >, &, quotes, spaces, accented
# letters) are routine (JSON, HTML, URLs) and cannot hide a token, so runs whose escapes only stand
# for those are not decoded: that keeps escape-heavy text from being rescanned over and over.
TOKEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+/=:@")


class EscapeSequenceDecoder(Decoder):
    """Encodings that escape characters one at a time inside otherwise plain text, such as
    \\u0067, %67 or &#103;. A candidate is a run of plain characters and escapes holding at least
    one escape, so a token escaped only in part (glpat-\\u0041bc...) is decoded whole.

    Subclasses set `escape` (regex for one escape sequence), optionally `plain` (regex for one
    character that can sit between escapes in a run; it must not match the escape's first
    character), and implement unescape and encode.
    """

    escape = ""
    plain = r"[^\s\"'`]"

    def __init__(self):
        self._escape_re = re.compile(self.escape)
        # Anchored to the start of a run (not preceded by a plain character), so a long run
        # without escapes is tried once, not once per character.
        self.pattern = re.compile(
            rf"(?<!{self.plain})(?:{self.plain})*(?:{self.escape})(?:{self.plain}|{self.escape})*")

    def unescape(self, sequence):
        """The text one escape sequence stands for (None to leave it as it is)."""
        raise NotImplementedError

    def unescape_run(self, run):
        """run with every escape sequence replaced; returns text, or bytes for the charsets."""
        def replace(m):
            value = self.unescape(m.group(0))
            return m.group(0) if value is None else value
        return self._escape_re.sub(replace, run)

    def decode(self, encoded):
        if not any((self.unescape(m.group(0)) or "") in TOKEN_CHARS
                   for m in self._escape_re.finditer(encoded)):
            return None
        return self.unescape_run(encoded)
