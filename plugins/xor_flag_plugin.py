"""XOR known-plaintext attack: guess that the text starts with a flag prefix."""

from plugins.base import Plugin
from classical.xor_known_plaintext import recover_xor_with_prefix


class XorFlagPlugin(Plugin):
    """XOR known-plaintext attack using common flag prefixes (hex input)."""

    name = "XOR known-plaintext (flag prefix)"

    cost = 2

    input_mode = "hex"

    def __init__(self):
        # The result of the last apply(), used by explain()
        self.best_candidate = None

    def _attack(self, state):
        """Return the recovered result as a dict, or None if no prefix works."""
        if not isinstance(state, str):
            raise TypeError("Input must be text")
        ciphertext = bytes.fromhex("".join(state.split()))
        return recover_xor_with_prefix(ciphertext)

    def detect(self, state):
        """Return 0.98 if a flag prefix gives a readable result, else 0.0.

        A whole readable flag is very strong evidence, so the score is high.
        """
        try:
            if self._attack(state):
                return 0.98
            return 0.0
        except (TypeError, ValueError):
            return 0.0

    def apply(self, state):
        """Run the attack and return the plaintext as bytes."""
        result = self._attack(state)
        if result is None:
            raise ValueError("No flag prefix gives a readable result")
        self.best_candidate = result
        return result["plaintext"]

    def explain(self, params=None):
        """Describe the prefix and the key it gave."""
        if self.best_candidate is None:
            return "XOR known-plaintext attack has not been performed."
        return (
            f"Known-plaintext attack: the text starts with "
            f"'{self.best_candidate['prefix']}', so ciphertext XOR prefix "
            f"gives the key (hex): {self.best_candidate['key_hex']}."
        )
