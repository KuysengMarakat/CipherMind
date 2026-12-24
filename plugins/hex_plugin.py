"""Hexadecimal decoding plugin."""

from plugins.base import Plugin


class HexPlugin(Plugin):
    """Decode hex text such as "4142" into bytes."""

    name = "Hexadecimal"

    cost = 1

    input_mode = "hex"

    def detect(self, state):
        """Return 0.95 if the text is valid hex, else 0.0."""

        try:
            self._decode(state)
            return 0.95

        except (ValueError, TypeError):
            return 0.0

    def apply(self, state):
        """Decode the text."""

        return self._decode(state)

    def explain(self, params=None):
        """Describe the step."""

        return "Decoded input using Hexadecimal."

    def _decode(self, state):
        """Turn hex text into bytes. Raise ValueError if it is not hex."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        # Spaces between the bytes are allowed, so remove them.
        cleaned = "".join(state.split())

        if not cleaned:
            raise ValueError("Input cannot be empty")

        # Each byte is two hex digits.
        if len(cleaned) % 2 != 0:
            raise ValueError("Invalid hexadecimal length")

        for character in cleaned:

            if character not in "0123456789abcdefABCDEF":
                raise ValueError("Invalid hexadecimal character")

        return bytes.fromhex(cleaned)
