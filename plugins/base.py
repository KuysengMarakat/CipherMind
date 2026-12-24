"""The Plugin base class and a small helper shared by the cipher plugins."""


class Plugin:
    """One step the search can try, for example "decode Base64".

    Each plugin says how likely it fits the input (detect), does the
    step (apply) and describes what it did (explain).
    """

    name = "Unknown"

    # The search adds this to the path cost, so slow attacks (cost 10)
    # are tried after cheap decodes (cost 1).
    cost = 1

    # The kind of input the plugin expects: "text", "hex", "base64", ...
    # The candidate generator only offers a plugin input of its kind.
    input_mode = "text"

    # True for simple text changes that keep an encoding's letters
    # (Reverse, Atbash, Caesar, Affine). Used to find a cipher hidden between
    # two encodings: see hidden_layer_candidates() in
    # candidates/candidate_generation.py.
    keeps_encoding_alphabet = False

    def detect(self, state):
        """Return a confidence from 0.0 to 1.0 that this step fits the input."""
        raise NotImplementedError

    def apply(self, state):
        """Do the step and return the result as bytes."""
        raise NotImplementedError

    def explain(self, params=None):
        """Return one sentence that describes the step."""
        return "Plugin operation completed."


def has_english_letter(text):
    """Return True if the text contains at least one letter A-Z or a-z."""
    for char in text:
        if char.isascii() and char.isalpha():
            return True
    return False
