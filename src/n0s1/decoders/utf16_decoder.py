import re

from . import Decoder


class Utf16TextDecoder(Decoder):
    """UTF-16 text that was read as if it were UTF-8 or Latin-1: each ASCII character is followed
    (little-endian) or preceded (big-endian) by a NUL, so `g\\0l\\0p\\0...` hides `glp...` from the
    rules. Returns the raw bytes; the UTF-16 charsets turn them into text and name the chain step
    (utf-16-le / utf-16-be), so this decoder adds no step of its own."""

    name = ""
    pattern = [re.compile(r"(?:[\x01-\x7f]\x00)+"), re.compile(r"(?:\x00[\x01-\x7f])+")]

    def decode(self, encoded):
        return encoded.encode("latin-1")

    def encode(self, value):
        return value  # never in a chain: the charset step re-encodes
