"""Plugins for the less common encodings: Base58, Base85, octal, decimal,
URL encoding, HTML entities and Morse code."""

import re

from plugins.base import Plugin

from decoders.extra_decoders import (
    decode_base85,
    decode_octal,
    decode_decimal,
    decode_url,
    decode_html_entities,
    decode_morse,
    decode_base58_text,
)


# The characters each alphabet allows. Neither allows spaces.
BASE85_PATTERN = re.compile(
    r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+"
)

BASE58_PATTERN = re.compile(
    r"[1-9A-HJ-NP-Za-km-z]+"
)


def printable_ratio(data):
    """Return the share of bytes that are printable ASCII, tab or newline."""

    printable_count = 0

    for byte in data:
        if byte in (9, 10, 13) or 32 <= byte <= 126:
            printable_count += 1

    return printable_count / len(data)


class DecoderPlugin(Plugin):
    """Shared logic for the encodings in this file.

    Each subclass sets its name, label and input_mode, and replaces
    decoder() with the real decoding function.
    """

    input_mode = "encoded_extra"

    cost = 1

    label = "Encoding"

    def decoder(self, text):
        """Turn the text into bytes. Each subclass replaces this."""
        return text

    # ======================================
    # 1. VALIDATE INPUT FORMAT
    # ======================================

    def valid_input_shape(self, state):
        """Return False for text that is too short or has wrong characters."""

        candidate = state.strip()

        if len(candidate) < 6:
            return False

        if self.input_mode == "base58":
            if not BASE58_PATTERN.fullmatch(candidate):
                return False

        if self.input_mode == "base85":

            # Ordinary words also fit the Base85 alphabet, so skip them.
            if candidate.isalpha():
                return False

            if not BASE85_PATTERN.fullmatch(candidate):
                return False

        return True

    # ======================================
    # 2. DETECT ENCODING
    # ======================================

    def detect(self, state):
        """Return 0.95 if the text decodes to mostly printable bytes."""

        if not isinstance(state, str):
            return 0.0

        if not state.strip():
            return 0.0

        if not self.valid_input_shape(state):
            return 0.0

        try:
            decoded = self.apply(state)
        except (ValueError, TypeError, UnicodeError):
            return 0.0

        if not isinstance(decoded, (bytes, bytearray)):
            return 0.0

        if not decoded:
            return 0.0

        if printable_ratio(decoded) < 0.80:
            return 0.0

        return 0.95

    # ======================================
    # 3. DECODE INPUT
    # ======================================

    def apply(self, state):
        """Decode the text and return bytes."""

        # Base58 and Base85 have no spaces, so remove the outer ones.
        if self.input_mode in {"base58", "base85"}:
            state = state.strip()

        return self.decoder(state)

    # ======================================
    # 4. EXPLAIN OPERATION
    # ======================================

    def explain(self, params=None):
        """Describe the step."""

        return f"Decoded input using {self.label}."


class Base58Plugin(DecoderPlugin):
    """Decode Base58 text (the Bitcoin alphabet)."""

    input_mode = "base58"
    name = "Base58"
    label = "Base58"

    def decoder(self, text):
        return decode_base58_text(text)


class Base85Plugin(DecoderPlugin):
    """Decode Base85 text."""

    input_mode = "base85"
    name = "Base85"
    label = "Base85"

    def decoder(self, text):
        return decode_base85(text)


class OctalPlugin(DecoderPlugin):
    """Decode octal numbers such as "101 102" into bytes."""

    input_mode = "octal"
    name = "Octal"
    label = "Octal"

    def decoder(self, text):
        return decode_octal(text)


class DecimalPlugin(DecoderPlugin):
    """Decode decimal numbers such as "65 66" into bytes."""

    input_mode = "decimal"
    name = "Decimal"
    label = "Decimal"

    def decoder(self, text):
        return decode_decimal(text)


class URLPlugin(DecoderPlugin):
    """Decode URL encoding such as "%41%42"."""

    input_mode = "url"
    name = "URL encoding"
    label = "URL encoding"

    def decoder(self, text):
        return decode_url(text)


class HTMLEntityPlugin(DecoderPlugin):
    """Decode HTML entities such as "&#65;" or "&lt;"."""

    input_mode = "html"
    name = "HTML entities"
    label = "HTML entities"

    def decoder(self, text):
        return decode_html_entities(text)


class MorsePlugin(DecoderPlugin):
    """Decode Morse code (dots, dashes, / between words)."""

    input_mode = "morse"
    name = "Morse code"
    label = "Morse code"

    def decoder(self, text):
        return decode_morse(text)
