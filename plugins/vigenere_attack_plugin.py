"""Automatic attack on the Vigenere cipher."""

from plugins.base import Plugin

from classical.vigenere_attack import analyze_vigenere

from classical.vigenere_analysis import get_letters


class VigenereAttackPlugin(Plugin):
    """Guess the key length, then the key, and keep the best plaintext."""

    name = "Vigenere Automatic Analysis"

    # A slow attack, so the search tries it after the cheap steps.
    cost = 10

    # Fewer letters than this give too little statistics to work with.
    MIN_LETTERS = 12

    def __init__(self, max_key_length=12):

        self.max_key_length = max_key_length

        # The result of the last apply(), used by explain()
        self.best_candidate = None

    # ======================================
    # 1. CHECK INPUT SUITABILITY
    # ======================================

    def detect(self, state):
        """Return 0.5 for text with enough letters, else 0.0."""

        if not isinstance(state, str):
            return 0.0

        if not state.strip():
            return 0.0

        letters = get_letters(state)

        if len(letters) < self.MIN_LETTERS:
            return 0.0

        return 0.5

    # ======================================
    # 2. PERFORM AUTOMATIC ANALYSIS
    # ======================================

    def apply(self, state):
        """Run the attack and return the best plaintext as bytes."""

        analysis = analyze_vigenere(state, self.max_key_length)

        candidates = analysis["candidates"]

        if not candidates:
            raise ValueError("No Vigenere candidates found")

        # The candidates are sorted, best first.
        self.best_candidate = candidates[0]

        return self.best_candidate["plaintext"].encode("utf-8")

    # ======================================
    # 3. EXPLAIN RESULT
    # ======================================

    def explain(self, params=None):
        """Describe the key that was found."""

        if self.best_candidate is None:
            return "Vigenere analysis has not been performed."

        key = self.best_candidate["key"]

        key_length = self.best_candidate["key_length"]

        return (
            f"Automatic Vigenere analysis. "
            f"Estimated key: {key}. "
            f"Estimated key length: {key_length}."
        )
