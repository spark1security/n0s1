import html

from .escape_decoder import EscapeSequenceDecoder


class HtmlDecoder(EscapeSequenceDecoder):
    """HTML character references: decimal (&#103;), hexadecimal (&#x67;) and named (&lt;,
    &period;) entities. The semicolon is optional for numeric references, as browsers accept."""

    name = "html-encoding"
    escape = r"&#[0-9]{1,7};?|&#[xX][0-9a-fA-F]{1,6};?|&[A-Za-z][A-Za-z0-9]{1,31};"
    plain = r"[^\s\"'`<>&]"

    def unescape(self, sequence):
        text = html.unescape(sequence)
        return None if text == sequence else text

    def encode(self, value):
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8", "replace")
        return "".join(f"&#{ord(c)};" for c in value)
