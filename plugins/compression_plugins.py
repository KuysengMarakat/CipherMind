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
    cleaned = "".join(text.split())
    return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)


def hex_bytes(text):
    return bytes.fromhex("".join(text.split()))


class DecompressPlugin(Plugin):
    """Shared logic: decode with `self.decode`, then decompress."""

    cost = 1
    decode = staticmethod(lambda text: b"")
    label = ""

    def _run(self, state):
        if not isinstance(state, str):
            raise TypeError("Input must be text")
        return decompress(self.decode(state))

    def detect(self, state):
        try:
            self._run(state)
            # Slightly above a plain decode: a valid compressed stream
            # is strong evidence of this exact layer.
            return 0.97
        except (ValueError, TypeError, zlib.error):
            return 0.0

    def apply(self, state):
        return self._run(state)

    def explain(self, params=None):
        return f"Decoded {self.label} and decompressed (zlib/gzip)."


class Base64DecompressPlugin(DecompressPlugin):
    name = "Base64 + decompress"
    input_mode = "base64"
    label = "Base64"
    decode = staticmethod(base64_bytes)


class HexDecompressPlugin(DecompressPlugin):
    name = "Hex + decompress"
    input_mode = "hex"
    label = "hexadecimal"
    decode = staticmethod(hex_bytes)
