"""Automatic attack on a simple substitution cipher."""

from plugins.base import Plugin

from classical.substitution_recovery import recover_substitution


class SubstitutionAttackPlugin(Plugin):
    """Recover a substitution key by hill climbing on quadgram scores."""

    name = "Automatic Substitution Analysis"

    # A slow attack, so the search tries it after the cheap steps.
    cost = 10

    # Fewer letters than this give too little statistics to work with.
    MIN_LETTERS = 30

    # Measured on the benchmark: 1 round recovered only ~40% of the
    # texts; 30 rounds with up to 12 restarts recovered all of them.
    # Restarts stop early once the text reads like English, so easy
    # texts stay fast.
    def __init__(
        self,
        max_rounds=30,
        restarts=12,
        max_input_chars=1200
    ):

        self.max_rounds = max_rounds

        self.restarts = restarts

        self.max_input_chars = max_input_chars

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

        # Very long inputs would make the attack too slow.
        if len(state) > self.max_input_chars:
            return 0.0

        letter_count = 0

        for char in state:
            if char.isascii() and char.isalpha():
                letter_count += 1

        if letter_count < self.MIN_LETTERS:
            return 0.0

        return 0.5

    # ======================================
    # 2. PERFORM AUTOMATIC RECOVERY
    # ======================================

    def apply(self, state):
        """Run the attack and return the best plaintext as bytes."""

        self.best_candidate = recover_substitution(
            state,
            max_rounds=self.max_rounds,
            restarts=self.restarts
        )

        plaintext = self.best_candidate["plaintext"]

        return plaintext.encode("utf-8")

    # ======================================
    # 3. EXPLAIN RESULT
    # ======================================

    def explain(self, params=None):
        """Describe the recovered key and its score."""

        if self.best_candidate is None:
            return "Substitution analysis has not been performed."

        key = self.best_candidate["key"]

        score = self.best_candidate["quadgram_score"]

        return (
            f"Automatic substitution analysis completed. "
            f"Recovered key: {key}. "
            f"Quadgram score: {score}."
        )
