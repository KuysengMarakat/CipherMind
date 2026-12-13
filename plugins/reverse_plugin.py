from plugins.base import Plugin


class ReversePlugin(Plugin):
    """Reverse the text (proposal Module B: "reversal")."""

    name = "Reverse"

    cost = 1

    keeps_encoding_alphabet = True

    # Check whether reversing is worth trying
    def detect(self, state):

        if not isinstance(state, str) or len(state.strip()) < 2:
            return 0.0

        text = state.strip()

        # Strong hints: reversed Base64 starts with its "=" padding,
        # and a reversed flag has "}" before "{".
        if text.startswith("=") or (
            "}" in text and "{" in text and text.index("}") < text.index("{")
        ):
            return 0.9

        # Otherwise it is only worth a try.
        return 0.5

    # Reverse the text
    def apply(self, state):

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        return state[::-1].encode("utf-8")

    # Explain the operation
    def explain(self, params=None):
        return "Reversed the text."
