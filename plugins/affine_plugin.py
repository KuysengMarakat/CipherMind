"""Affine cipher plugins: one plugin for each key pair (a, b)."""

from plugins.base import Plugin, has_english_letter

from classical.affine import (
    affine_decrypt,
    VALID_A_VALUES
)


class AffinePlugin(Plugin):
    """Decrypt Affine with one fixed key pair (a, b)."""

    cost = 1
    # Affine changes letters only, so encoded text keeps its look.
    keeps_encoding_alphabet = True

    def __init__(self, a, b):

        # a is the multiply key, b is the add key.
        self.a = a
        self.b = b

        self.name = f"Affine (a={a}, b={b})"

    def detect(self, state):
        """Any English letter makes the input worth a try."""

        if isinstance(state, str) and has_english_letter(state):
            return 0.5

        return 0.0

    def apply(self, state):
        """Decrypt with this plugin's keys."""

        plaintext = affine_decrypt(state, self.a, self.b)

        return plaintext.encode("utf-8")

    def explain(self, params=None):
        """Describe the keys used."""

        return (
            f"Decrypted using Affine Cipher "
            f"with a={self.a} and b={self.b}."
        )


def create_affine_plugins():
    """Return one AffinePlugin for every useful key pair."""

    plugins = []

    for a in VALID_A_VALUES:

        for b in range(26):

            # a = 1, b = 0 changes nothing (x -> x), so skip it.
            if a == 1 and b == 0:
                continue

            plugins.append(AffinePlugin(a, b))

    return plugins
