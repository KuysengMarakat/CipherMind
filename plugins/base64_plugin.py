"""Base64 decoding plugin with strict checks."""

import base64

from plugins.base import Plugin


class Base64Plugin(Plugin):
    """Decode Base64 text into bytes."""

    name = "Base64"

    cost = 1
    input_mode = "base64"

    def detect(self, state):
        """Return 0.95 if the text is valid Base64, else 0.0."""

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

        return "Decoded input using Base64."

    def _decode(self, state):
        """Decode strict Base64. Raise ValueError if the text is not Base64."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        # Base64 is often split over lines, so ignore all whitespace.
        cleaned = "".join(state.split())

        if not cleaned:
            raise ValueError("Input cannot be empty")

        # Every 4 characters hold 3 bytes. One extra character alone
        # cannot hold a full byte, so this length is never valid.
        if len(cleaned) % 4 == 1:
            raise ValueError("Invalid Base64 length")

        padded = add_padding(cleaned)

        decoded = base64.b64decode(padded, validate=True)

        check_round_trip(decoded, cleaned)

        return decoded


def add_padding(cleaned):
    """Return the text with "=" added so its length is a multiple of 4."""

    if "=" in cleaned:

        # The text has its own padding, so it must already be complete.
        if len(cleaned) % 4 != 0:
            raise ValueError("Invalid Base64 padding")

        return cleaned

    missing = (4 - len(cleaned) % 4) % 4

    return cleaned + ("=" * missing)


def check_round_trip(decoded, cleaned):
    """Raise ValueError unless encoding the bytes again gives the same text.

    Some ordinary words decode by luck. Encoding them again shows
    that they are not real Base64.
    """

    encoded_again = base64.b64encode(decoded).decode("ascii")

    # Input without padding is compared without padding.
    if "=" not in cleaned:
        encoded_again = encoded_again.rstrip("=")

    if encoded_again != cleaned:
        raise ValueError("Invalid Base64 representation")
