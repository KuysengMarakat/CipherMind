"""Base32 decoding plugin."""

from plugins.base import Plugin

from decoders.base32_decoder import decode_base32

from input_intelligence.format_detector import (
    decode_possible_formats
)


class Base32Plugin(Plugin):
    """Decode Base32 text into bytes."""

    name = "Base32"

    cost = 1

    input_mode = "base32"

    # ======================================
    # 1. DETECT BASE32
    # ======================================

    def detect(self, state):
        """Return 0.95 if the format detector accepts the text as Base32."""

        if not isinstance(state, str):
            return 0.0

        if not state.strip():
            return 0.0

        # Spaces inside the text make the guess unsafe, so say no.
        if any(char.isspace() for char in state.strip()):
            return 0.0

        candidates = decode_possible_formats(state)

        if "Base32" not in candidates:
            return 0.0

        return 0.95

    # ======================================
    # 2. DECODE BASE32
    # ======================================

    def apply(self, state):
        """Decode the text."""

        return decode_base32(state)

    # ======================================
    # 3. EXPLAIN OPERATION
    # ======================================

    def explain(self, params=None):
        """Describe the step."""

        return "Decoded input using Base32."
