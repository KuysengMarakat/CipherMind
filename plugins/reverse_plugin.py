"""Reverse plugin: read the text backwards."""

from plugins.base import Plugin


class ReversePlugin(Plugin):
    """Reverse the text (proposal Module B: "reversal")."""

    name = "Reverse"

    cost = 1

    keeps_encoding_alphabet = True

    def detect(self, state):
        """Return 0.9 for clear signs of reversed text, else 0.5."""

        if not isinstance(state, str) or len(state.strip()) < 2:
            return 0.0

        text = state.strip()

        # Reversed Base64 starts with its "=" padding.
        if text.startswith("="):
            return 0.9

        # A reversed flag has "}" before "{".
        if "}" in text and "{" in text:
            if text.index("}") < text.index("{"):
                return 0.9

        # Otherwise it is only worth a try.
        return 0.5

    def apply(self, state):
        """Return the text backwards, as bytes."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        return state[::-1].encode("utf-8")

    def explain(self, params=None):
        """Describe the step."""

        return "Reversed the text."
