"""Automatic attack on repeating-key XOR (hex input)."""

from plugins.base import Plugin

from classical.xor_recovery import analyze_repeating_key_xor


class XorAttackPlugin(Plugin):
    """Guess the key length, then each key byte, and keep the best plaintext."""

    name = "Automatic XOR Analysis"

    # A slow attack, so the search tries it after the cheap steps.
    cost = 10

    # XOR output is raw bytes, so the challenge gives it as hex text.
    input_mode = "hex"

    def __init__(self, max_key_length=12):

        self.max_key_length = max_key_length

        # The result of the last apply(), used by explain()
        self.best_candidate = None

    def convert_input(self, state):
        """Turn hex text into bytes. Raise an error if it is not usable."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        try:
            data = bytes.fromhex(state)

        except ValueError:
            raise ValueError("Input must be hexadecimal text")

        if len(data) < 4:
            raise ValueError("Ciphertext is too short")

        return data

    def detect(self, state):
        """Return 0.5 for hex input of at least 4 bytes, else 0.0."""

        try:
            self.convert_input(state)
            return 0.5

        except (TypeError, ValueError):
            return 0.0

    def apply(self, state):
        """Run the attack and return the best plaintext as bytes."""

        ciphertext = self.convert_input(state)

        candidates = analyze_repeating_key_xor(
            ciphertext,
            max_key_length=self.max_key_length
        )

        if not candidates:
            raise ValueError("No XOR candidates found")

        # The candidates are sorted, best first.
        self.best_candidate = candidates[0]

        return self.best_candidate["plaintext"]

    def explain(self, params=None):
        """Describe the key that was found."""

        if self.best_candidate is None:
            return "XOR analysis has not been performed."

        key = self.best_candidate["key_hex"]

        key_length = self.best_candidate["key_length"]

        return (
            f"Automatic XOR analysis completed. "
            f"Recovered key (hex): {key}. "
            f"Estimated key length: {key_length}."
        )
