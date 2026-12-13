
from plugins.registry import create_default_plugins

from input_intelligence.format_detector import decode_possible_formats

from scoring.plaintext_detection import (
    is_likely_english_plaintext
)


class CandidateGenerator:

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

        if max_plugin_cost is None:
            return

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

        plugin_cost = getattr(plugin, "cost", 1)

        if max_plugin_cost is None:
            return True

        return plugin_cost <= max_plugin_cost

    # ======================================
    # 3. IDENTIFY INPUT MODE
    # ======================================

    def detect_input_mode(
        self,
        state,
        max_plugin_cost=None
    ):

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        self.validate_max_plugin_cost(max_plugin_cost)

        # STEP 1: Detect possible encodings.

        detected_formats = decode_possible_formats(state)

        # STEP 2: Check structured encoding formats first.

        preferred_modes = (
            "decimal",
            "octal",
            "morse",
            "url",
            "html"
        )

        for preferred_mode in preferred_modes:

            for plugin in self.plugins:

                plugin_mode = getattr(
                    plugin,
                    "input_mode",
                    "text"
                )

                if plugin_mode != preferred_mode:
                    continue

                if not self.is_cost_allowed(
                    plugin,
                    max_plugin_cost
                ):
                    continue

                if plugin.detect(state) >= self.threshold:
                    return preferred_mode

        # STEP 3: Binary detection.

        if "Binary" in detected_formats:
            return "binary"

        # STEP 4: Hexadecimal detection.

        if "Hexadecimal" in detected_formats:
            return "hex"

        # STEP 5: Base32 detection.

        if "Base32" in detected_formats:
            return "base32"

        # STEP 6: Base64 detection.

        if "Base64" in detected_formats:
            return "base64"

        # STEP 7: Original plaintext detection.
        # Check plaintext before ambiguous Base58/Base85.
        # This prevents ordinary English from being
        # incorrectly classified as an encoding.

        if is_likely_english_plaintext(
            state.encode("utf-8")
        ):
            return "plaintext"

        # STEP 8: Check other encoding formats.

        additional_modes = {
            "base58",
            "base85"
        }

        for plugin in self.plugins:

            mode = getattr(
                plugin,
                "input_mode",
                "text"
            )

            if mode not in additional_modes:
                continue

            if not self.is_cost_allowed(
                plugin,
                max_plugin_cost
            ):
                continue

            if plugin.detect(state) >= self.threshold:
                return mode

        # STEP 9: Ordinary text.

        return "text"

    # ======================================
    # 4. CHECK READABLE HEXADECIMAL
    # ======================================

    def is_readable_hex(self, state):

        try:
            decoded_bytes = bytes.fromhex(state)
            decoded_text = decoded_bytes.decode("utf-8")

        except (ValueError, UnicodeDecodeError):
            return False

        if not decoded_text:
            return False

        printable_count = sum(
            char.isprintable() or char in "\t\n\r"
            for char in decoded_text
        )

        printable_ratio = (
            printable_count / len(decoded_text)
        )

        return printable_ratio >= 0.90

    # ======================================
    # 5. CHECK WHETHER A LAYER DECODES CLEANLY
    # ======================================

    # Share of printable bytes a decode needs before it counts as clean.
    READABLE_RATIO = 0.90

    @staticmethod
    def printable_ratio(data):
        """Share of bytes that are printable ASCII, tab or newline."""
        if not data:
            return 0.0
        printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in data)
        return printable / len(data)

    def decodes_cleanly(self, state, input_mode, min_length=1):
        """
        True when a cheap decoder for input_mode turns state into readable
        bytes (text, or another printable encoding layer).

        Only cost-1 decoders are used, never the slow attacks, so this is
        safe to call for every search state.
        """
        for plugin in self.plugins:
            if getattr(plugin, "input_mode", "text") != input_mode:
                continue
            if getattr(plugin, "cost", 1) > 1:
                continue
            try:
                if plugin.detect(state) < self.threshold:
                    continue
                decoded = plugin.apply(state)
            except Exception:
                continue
            if isinstance(decoded, str):
                decoded = decoded.encode("utf-8")
            if (
                isinstance(decoded, bytes)
                and len(decoded) >= min_length
                and self.printable_ratio(decoded) >= self.READABLE_RATIO
            ):
                return True
        return False

    def hidden_layer_candidates(self, state, input_mode, max_plugin_cost=None):
        """
        Keyless transforms that reveal a clean encoding layer.

        Text such as reversed Base64, or Base64 put through Caesar, still
        looks like Base64, so a direct decode gives junk. When that happens,
        try each alphabet-keeping transform (Reverse, Atbash, Caesar) and
        keep the ones whose output then decodes cleanly.
        """
        if self.decodes_cleanly(state, input_mode):
            return []

        found = []
        for plugin in self.plugins:
            if not getattr(plugin, "keeps_encoding_alphabet", False):
                continue
            if not self.is_cost_allowed(plugin, max_plugin_cost):
                continue
            try:
                confidence = plugin.detect(state)
                if confidence < self.threshold:
                    continue
                transformed = plugin.apply(state)
                if isinstance(transformed, bytes):
                    transformed = transformed.decode("utf-8")
            except Exception:
                continue
            if transformed == state:
                continue
            # The revealed layer is usually the same encoding (reversed
            # Base64 is Base64), but not always: Atbash on hex text gives
            # letters outside a-f, so it first looks like Base64. Check the
            # same encoding first, then whatever the new text looks like.
            reveal_mode = input_mode
            if not self.decodes_cleanly(transformed, input_mode, min_length=4):
                try:
                    reveal_mode = self.detect_input_mode(transformed)
                except (TypeError, ValueError):
                    continue
                if reveal_mode == input_mode or reveal_mode not in self.ENCODED_MODES:
                    continue
            # A few readable bytes can appear by chance, so ask for at
            # least four before trusting the decode.
            if self.decodes_cleanly(transformed, reveal_mode, min_length=4):
                found.append({
                    "name": plugin.name,
                    "confidence": confidence,
                    "cost": getattr(plugin, "cost", 1),
                    "plugin": plugin,
                })
        return found

    # ======================================
    # 6. GENERATE CANDIDATES
    # ======================================

    def generate(
        self,
        state,
        max_plugin_cost=None
    ):

        if not isinstance(state, str):
            raise TypeError("Input must be text")

        self.validate_max_plugin_cost(max_plugin_cost)

        # Identify input mode.

        input_mode = self.detect_input_mode(
            state,
            max_plugin_cost=max_plugin_cost
        )

        # Do not decrypt original readable plaintext.

        if input_mode == "plaintext":
            return []

        candidates = []

        # Check every registered plugin.

        for plugin in self.plugins:

            plugin_mode = getattr(
                plugin,
                "input_mode",
                "text"
            )

            plugin_cost = getattr(
                plugin,
                "cost",
                1
            )

            # STEP 1: Computational cost filtering.

            if (
                max_plugin_cost is not None
                and plugin_cost > max_plugin_cost
            ):
                continue

            # STEP 2: Input compatibility.

            if input_mode in self.ENCODED_MODES:

                # Base58 and Base85 text is often also valid Base64, and the
                # mode check prefers Base64, so always try these two decoders
                # as well. (Only two cheap decoders, so the search stays small.)
                if plugin_mode != input_mode and plugin_mode not in ("base58", "base85"):
                    continue

            else:

                if plugin_mode in self.ENCODED_MODES:
                    continue

            # STEP 3: Plugin suitability.

            confidence = plugin.detect(state)

            if confidence < self.threshold:
                continue

            # STEP 4: Register candidate.

            candidates.append({

                "name": plugin.name,

                "confidence": confidence,

                "cost": plugin_cost,

                "plugin": plugin

            })

        # STEP 5: A keyless cipher may sit between two encodings
        # (reversed Base64, Caesar-shifted Base64, ...).

        if input_mode in self.ENCODED_MODES:
            candidates.extend(
                self.hidden_layer_candidates(
                    state, input_mode, max_plugin_cost=max_plugin_cost
                )
            )

        # STEP 6: Sort by computational cost.

        candidates.sort(
            key=lambda item: item["cost"]
        )

        return candidates
