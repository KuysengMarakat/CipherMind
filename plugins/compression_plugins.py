"""
Decode and decompress in one step (proposal Module B: zlib and gzip).

Compressed data is binary, and the search works on text between
steps, so decompression is done together with the decode that
reveals it: Base64 + decompress, and Hex + decompress.
"""

import base64
import zlib

from plugins.base import Plugin


def decompress(data):
    """Decompress zlib or gzip data. wbits=47 accepts both formats."""
    return zlib.decompress(data, 47)


def base64_bytes(text):
    """Decode Base64 text. Missing "=" padding is added first."""
    cleaned = "".join(text.split())
    missing = (4 - len(cleaned) % 4) % 4
    return base64.b64decode(cleaned + "=" * missing, validate=True)


def hex_bytes(text):
    """Decode hex text. Spaces are ignored."""
    return bytes.fromhex("".join(text.split()))


class DecompressPlugin(Plugin):
    """Shared logic: decode the text with decode(), then decompress."""

    cost = 1
    label = ""

    def decode(self, text):
        """Turn the text into bytes. Each subclass replaces this.

        Empty bytes never decompress, so this base class finds nothing.
        """
        return b""

    def _run(self, state):
        """Decode, then decompress. Raise an error if either step fails."""
        if not isinstance(state, str):
            raise TypeError("Input must be text")
        return decompress(self.decode(state))

    def detect(self, state):
        """Return 0.97 if the text decodes to valid compressed data."""
        try:
            self._run(state)
            # Slightly above a plain decode (0.95): a valid compressed
            # stream is strong evidence of this exact layer.
            return 0.97
        except (ValueError, TypeError, zlib.error):
            return 0.0

    def apply(self, state):
        """Decode and decompress the text."""
        return self._run(state)

    def explain(self, params=None):
        """Describe the step."""
        return f"Decoded {self.label} and decompressed (zlib/gzip)."


class Base64DecompressPlugin(DecompressPlugin):
    """Base64 text that hides zlib or gzip data."""

    name = "Base64 + decompress"
    input_mode = "base64"
    label = "Base64"

    def decode(self, text):
        return base64_bytes(text)


class HexDecompressPlugin(DecompressPlugin):
    """Hex text that hides zlib or gzip data."""

    name = "Hex + decompress"
    input_mode = "hex"
    label = "hexadecimal"

    def decode(self, text):
        return hex_bytes(text)
