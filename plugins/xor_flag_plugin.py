from plugins.base import Plugin
from classical.xor_known_plaintext import recover_xor_with_prefix


class XorFlagPlugin(Plugin):
    """XOR known-plaintext attack using common flag prefixes (hex input)."""

    name = "XOR known-plaintext (flag prefix)"

    cost = 2

    input_mode = "hex"

    def __init__(self):
        self.best_candidate = None

    def _attack(self, state):
        if not isinstance(state, str):
            raise TypeError("Input must be text")
        ciphertext = bytes.fromhex("".join(state.split()))
        return recover_xor_with_prefix(ciphertext)

    def detect(self, state):
        try:
            return 0.98 if self._attack(state) else 0.0
        except (TypeError, ValueError):
            return 0.0

    def apply(self, state):
        result = self._attack(state)
        if result is None:
            raise ValueError("No flag prefix gives a readable result")
        self.best_candidate = result
        return result["plaintext"]

    def explain(self, params=None):
        if self.best_candidate is None:
            return "XOR known-plaintext attack has not been performed."
        return (
            f"Known-plaintext attack: the text starts with "
            f"'{self.best_candidate['prefix']}', so ciphertext XOR prefix "
            f"gives the key (hex): {self.best_candidate['key_hex']}."
        )
