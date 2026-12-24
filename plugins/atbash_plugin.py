"""Atbash plugin: swap A<->Z, B<->Y, and so on."""

from plugins.base import Plugin, has_english_letter

from classical.atbash import atbash_transform


class AtbashPlugin(Plugin):
    """Apply the Atbash cipher. It has no key, so one plugin is enough."""

    name = "Atbash"

    cost = 1

    keeps_encoding_alphabet = True

    def detect(self, state):
        """Any English letter makes the input worth a try.

        0.5 means "worth testing", not "this is Atbash".
        """

        if isinstance(state, str) and has_english_letter(state):
            return 0.5

        return 0.0

    def apply(self, state):
        """Apply Atbash. It is its own inverse, so this also decrypts."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        result = atbash_transform(state)

        return result.encode("utf-8")

    def explain(self, params=None):
        """Describe the step."""

        return "Transformed input using Atbash Cipher."
