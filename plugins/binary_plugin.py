"""Binary decoding plugin: groups of 8 bits become bytes."""

from plugins.base import Plugin


class BinaryPlugin(Plugin):
    """Decode text such as "01000001 01000010" into bytes."""

    name = "Binary"

    cost = 1

    input_mode = "binary"

    # ======================================
    # 1. Detect Binary
    # ======================================

    def detect(self, state):
        """Return 0.95 if the text is valid binary, else 0.0."""

        try:
            self._decode(state)
            return 0.95

        except (ValueError, TypeError):
            return 0.0

    # ======================================
    # 2. Decode Binary
    # ======================================

    def apply(self, state):
        """Decode the text."""

        return self._decode(state)

    # ======================================
    # 3. Explain Operation
    # ======================================

    def explain(self, params=None):
        """Describe the step."""

        return "Decoded input using Binary."

    # ======================================
    # 4. Internal Decoder
    # ======================================

    def _decode(self, state):
        """Turn 0/1 text into bytes. Raise ValueError if it is not binary."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        # Spaces between the bytes are allowed, so remove them.
        cleaned = "".join(state.split())

        if not cleaned:
            raise ValueError("Input cannot be empty")

        for character in cleaned:

            if character not in "01":
                raise ValueError("Invalid binary character")

        if len(cleaned) % 8 != 0:
            raise ValueError(
                "Binary length must be a multiple of 8"
            )

        byte_values = []

        for start in range(0, len(cleaned), 8):

            byte_string = cleaned[start:start + 8]

            byte_values.append(int(byte_string, 2))

        return bytes(byte_values)
