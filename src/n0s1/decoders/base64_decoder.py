import base64
import binascii
import re

from . import Decoder, _bytes_to_text


class Base64Decoder(Decoder):
    """Standard (+/) and URL-safe (-_) base64, with or without padding."""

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
                data = base64.urlsafe_b64decode(padded)
            else:
                data = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            return None
        return _bytes_to_text(data)

    def encode(self, text):
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
