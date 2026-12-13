
class Plugin:

    # Default plugin name
    name = "Unknown"

    # Default computational cost
    cost = 1

    # Input classification
    # Plugins process ordinary text by default.
    input_mode = "text"

    # True for cheap, keyless text transforms that keep an encoding's
    # alphabet (Reverse, Atbash, Caesar). Reversed or Caesar-shifted
    # Base64 still looks like Base64, so the candidate generator also tries
    # these on encoded-looking input, keeping one only when its output then
    # decodes cleanly. Affine also keeps the alphabet but has hundreds of
    # variants, so it is left out to keep the search small.
    keeps_encoding_alphabet = False

    # Check whether the plugin supports the input
    def detect(self, state):
        raise NotImplementedError

    # Perform the plugin operation
    def apply(self, state):
        raise NotImplementedError

    # Explain the operation
    def explain(self, params=None):
        return "Plugin operation completed."
