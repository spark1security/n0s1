import codecs

from . import Charset


class Utf8Charset(Charset):
    """UTF-8, with or without a byte order mark."""

    name = "utf-8"

    def decode(self, data):
        try:
            return bytes(data).decode("utf-8-sig")
        except UnicodeDecodeError:
            return None

    def encode(self, text):
        return text.encode("utf-8")


class Utf16Charset(Charset):
    """UTF-16 in one byte order, with or without a byte order mark.

    Without a BOM, bytes are only read as UTF-16 when they look like it: at least half of the
    high bytes are zero, as in Latin text (and so in tokens). Without that check, almost any
    even-length bytes would decode to printable CJK characters.
    """

    MIN_ZERO_HIGH_BYTES = 0.5

    def __init__(self, byte_order="le"):
        self.byte_order = byte_order
        self.name = f"utf-16-{byte_order}"
        self._codec = self.name
        self._bom = codecs.BOM_UTF16_LE if byte_order == "le" else codecs.BOM_UTF16_BE

    def decode(self, data):
        data = bytes(data)
        has_bom = data.startswith(self._bom)
        if has_bom:
            data = data[len(self._bom):]
        if not data or len(data) % 2:
            return None
        if not has_bom:
            high = data[1::2] if self.byte_order == "le" else data[0::2]
            if high.count(0) < len(high) * self.MIN_ZERO_HIGH_BYTES:
                return None
        try:
            return data.decode(self._codec)
        except UnicodeDecodeError:
            return None

    def encode(self, text):
        return text.encode(self._codec)
