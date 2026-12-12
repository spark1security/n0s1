import base64
import binascii
import re

from . import Decoder


class Base64Decoder(Decoder):
    """Standard (+/) and URL-safe (-_) base64, with or without padding. Decodes to bytes, which
    the charsets (UTF-8, UTF-16) turn into text."""

    name = "base64"
    # Two alphabets, matched separately, so a blob next to a '-' (as in `key-<blob>`) still starts
    # where the standard-alphabet blob starts.
    pattern = [re.compile(r"[A-Za-z0-9+/]+={0,2}"), re.compile(r"[A-Za-z0-9_-]+={0,2}")]

    def decode(self, encoded):
        body = encoded.rstrip("=")
        if len(body) % 4 == 1:
            return None
        padded = body + "=" * (-len(body) % 4)
        try:
            if "-" in padded or "_" in padded:
                return base64.urlsafe_b64decode(padded)
            return base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            return None

    def encode(self, value):
        if isinstance(value, str):
            value = value.encode("utf-8")
        return base64.b64encode(value).decode("ascii")
