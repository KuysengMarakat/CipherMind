"""Caesar cipher plugins: one plugin for each shift."""

from plugins.base import Plugin, has_english_letter
from classical.caesar import caesar_decrypt


class CaesarPlugin(Plugin):
    """Decrypt Caesar with one fixed shift."""

    name = "Caesar"

    cost = 1

    keeps_encoding_alphabet = True

    def __init__(self, shift=0):

        self.shift = shift

        self.name = f"Caesar (Shift {shift})"

    def detect(self, state):
        """Any English letter makes the input worth a try.

        0.5 means "worth testing", not "this is Caesar".
        """

        if isinstance(state, str) and has_english_letter(state):
            return 0.5

        return 0.0

    def apply(self, state):
        """Decrypt with this plugin's shift and return bytes."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        result = caesar_decrypt(state, self.shift)

        return result.encode("utf-8")

    def explain(self, params=None):
        """Describe the shift used."""

        return (
            f"Decrypted using Caesar Cipher "
            f"with shift {self.shift}."
        )


def create_caesar_plugins():
    """Return the 25 useful Caesar plugins (shifts 1 to 25).

    Shift 0 changes nothing, so it would only add a copy of the input.
    """

    plugins = []

    for shift in range(1, 26):
        plugins.append(CaesarPlugin(shift))

    return plugins
