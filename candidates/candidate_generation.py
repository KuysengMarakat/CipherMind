from plugins.registry import create_default_plugins

from input_intelligence.format_detector import decode_possible_formats

from scoring.plaintext_detection import (
    is_likely_english_plaintext
)


# Encodings with a very clear shape. They are checked first.
STRUCTURED_MODES = ("decimal", "octal", "morse", "url", "html")

# Results of the format detector, in the order they are trusted.
DETECTED_FORMAT_MODES = [
    ("Binary", "binary"),
    ("Hexadecimal", "hex"),
    ("Base32", "base32"),
    ("Base64", "base64"),
]

# Base58 and Base85 also match many normal words, so they are checked last.
AMBIGUOUS_MODES = ("base58", "base85")


def _count_printable_bytes(data):
    """Count bytes that are printable ASCII, tab or newline."""

    count = 0

    for byte in data:
        if 32 <= byte <= 126 or byte in (9, 10, 13):
            count += 1

    return count


class CandidateGenerator:
    """Decides what kind of input a text is, and which plugins to try on it."""

    ENCODED_MODES = {
        "binary",
        "hex",
        "base32",
        "base64",
        "base58",
        "base85",
        "octal",
        "decimal",
        "url",
        "html",
        "morse"
    }

    def __init__(self, threshold=0.50, plugins=None):

        self.threshold = threshold

        if plugins is None:
            self.plugins = create_default_plugins()
        else:
            self.plugins = plugins

    # ======================================
    # 1. VALIDATE COMPUTATIONAL COST
    # ======================================

    @staticmethod
    def validate_max_plugin_cost(max_plugin_cost):
        """Raise ValueError unless the cost limit is None or an int >= 0."""

        if max_plugin_cost is None:
            return

        # bool is a kind of int in Python, so reject it on purpose.
        if (
            isinstance(max_plugin_cost, bool)
            or not isinstance(max_plugin_cost, int)
            or max_plugin_cost < 0
        ):
            raise ValueError(
                "max_plugin_cost must be a non-negative integer"
            )

    # ======================================
    # 2. CHECK PLUGIN COST
    # ======================================

    @staticmethod
    def is_cost_allowed(plugin, max_plugin_cost):
        """True if the plugin is cheap enough. None means no limit."""

        plugin_cost = getattr(plugin, "cost", 1)

        if max_plugin_cost is None:
            return True

        return plugin_cost <= max_plugin_cost

    # ======================================
    # 3. IDENTIFY INPUT MODE
    # ======================================

    def _first_matching_mode(self, modes, state, max_plugin_cost):
        """Go through the plugins in order. Return the input mode of the
        first allowed plugin in `modes` that accepts the state, or None."""

        for plugin in self.plugins:

            plugin_mode = getattr(plugin, "input_mode", "text")

            if plugin_mode not in modes:
                continue

            if not self.is_cost_allowed(plugin, max_plugin_cost):
                continue

            if plugin.detect(state) >= self.threshold:
                return plugin_mode

        return None

    def detect_input_mode(
        self,
        state,
        max_plugin_cost=None
    ):
        """Guess what kind of input this is: an encoding such as "base64",
        "plaintext" (already readable), or "text" (maybe a classical cipher)."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        self.validate_max_plugin_cost(max_plugin_cost)

        # STEP 1: Structured encodings, in the order of STRUCTURED_MODES.
        for mode in STRUCTURED_MODES:
            found = self._first_matching_mode((mode,), state, max_plugin_cost)
            if found is not None:
                return mode

        # STEP 2: Binary, hex, Base32 and Base64 from the format detector.
        detected_formats = decode_possible_formats(state)

        for format_name, mode in DETECTED_FORMAT_MODES:
            if format_name in detected_formats:
                return mode

        # STEP 3: Check plaintext before Base58/Base85, so that ordinary
        # English is not taken for an encoding.
        if is_likely_english_plaintext(state.encode("utf-8")):
            return "plaintext"

        # STEP 4: Base58 or Base85, whichever plugin accepts it first.
        mode = self._first_matching_mode(AMBIGUOUS_MODES, state, max_plugin_cost)

        if mode is not None:
            return mode

        # STEP 5: Ordinary text.
        return "text"

    # ======================================
    # 4. FIND A CIPHER HIDDEN BETWEEN TWO ENCODINGS
    # ======================================

    def decodes_cleanly(self, state, input_mode):
        """
        True when a simple decoder for input_mode turns state into readable
        bytes: at least 4 bytes, and 90% of them printable.
        """
        for plugin in self.plugins:

            # Only the simple decoders (cost 1), never the slow attacks.
            if plugin.input_mode != input_mode or plugin.cost > 1:
                continue

            try:
                if plugin.detect(state) < self.threshold:
                    continue
                decoded = plugin.apply(state)
            except Exception:
                continue

            if isinstance(decoded, str):
                decoded = decoded.encode("utf-8")

            if len(decoded) < 4:
                continue

            if _count_printable_bytes(decoded) / len(decoded) >= 0.90:
                return True

        return False

    def decodes_after_change(self, changed, old_mode):
        """
        True when the changed text decodes cleanly, either as the old
        encoding or as the encoding it looks like now. (Caesar on hex
        text turns a-f into other letters, so it looks like Base64.
        Undoing the Caesar gives hex again, not Base64.)
        """
        if self.decodes_cleanly(changed, old_mode):
            return True

        new_mode = self.detect_input_mode(changed)

        if new_mode == old_mode or new_mode not in self.ENCODED_MODES:
            return False

        return self.decodes_cleanly(changed, new_mode)

    def hidden_layer_candidates(self, state, input_mode, max_plugin_cost=None):
        """
        Example: Base64 text put through Caesar still looks like Base64,
        but decoding it gives junk. In that case try Reverse, Atbash,
        Caesar and Affine first, and keep each one whose output then
        decodes cleanly.
        """
        if self.decodes_cleanly(state, input_mode):
            return []

        found = []

        for plugin in self.plugins:

            if not plugin.keeps_encoding_alphabet:
                continue

            if not self.is_cost_allowed(plugin, max_plugin_cost):
                continue

            changed = plugin.apply(state).decode("utf-8")

            if changed != state and self.decodes_after_change(changed, input_mode):
                found.append({
                    "name": plugin.name,
                    "confidence": plugin.detect(state),
                    "cost": plugin.cost,
                    "plugin": plugin
                })

        return found

    # ======================================
    # 5. GENERATE CANDIDATES
    # ======================================

    def _plugin_fits_mode(self, plugin, input_mode):
        """Encoded input goes only to its own decoder. Other input goes
        only to the cipher plugins, never to the decoders."""

        plugin_mode = getattr(plugin, "input_mode", "text")

        if input_mode in self.ENCODED_MODES:
            # Base58 and Base85 text is often also valid Base64, and the
            # mode check prefers Base64, so always try these two decoders
            # as well. (Only two cheap decoders, so the search stays small.)
            return plugin_mode == input_mode or plugin_mode in AMBIGUOUS_MODES

        return plugin_mode not in self.ENCODED_MODES

    def _direct_candidates(self, state, input_mode, max_plugin_cost):
        """Make a candidate for every allowed plugin that fits the input
        mode and is confident enough about the state."""

        candidates = []

        for plugin in self.plugins:

            if not self.is_cost_allowed(plugin, max_plugin_cost):
                continue

            if not self._plugin_fits_mode(plugin, input_mode):
                continue

            confidence = plugin.detect(state)

            if confidence < self.threshold:
                continue

            candidates.append({
                "name": plugin.name,
                "confidence": confidence,
                "cost": getattr(plugin, "cost", 1),
                "plugin": plugin
            })

        return candidates

    def generate(
        self,
        state,
        max_plugin_cost=None
    ):
        """Return the plugins worth trying on state, cheapest first. Each
        candidate is a dict with name, confidence, cost and plugin."""

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        self.validate_max_plugin_cost(max_plugin_cost)

        input_mode = self.detect_input_mode(
            state,
            max_plugin_cost=max_plugin_cost
        )

        # Do not decrypt original readable plaintext.
        if input_mode == "plaintext":
            return []

        candidates = self._direct_candidates(state, input_mode, max_plugin_cost)

        # A cipher may be hidden between two encodings
        # (for example reversed Base64, or Caesar-shifted Base64).
        if input_mode in self.ENCODED_MODES:
            candidates.extend(
                self.hidden_layer_candidates(state, input_mode, max_plugin_cost)
            )

        # sort() is stable, so plugins with the same cost keep their order.
        candidates.sort(key=lambda item: item["cost"])

        return candidates
