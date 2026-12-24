"""A small, bounded best-first beam-search engine for multi-layer CTF inputs."""

from dataclasses import dataclass, field
import hashlib
import re
import time

from candidates.candidate_generation import CandidateGenerator
from scoring.scorer import analyze_candidate
from scoring.plaintext_detection import is_likely_english_plaintext
from validation.input import validate_input
from validation.status import get_status, PARTIALLY_VERIFIED, UNSOLVED


# ==========================================
# 1. DATA STRUCTURES
# ==========================================

@dataclass
class SearchStep:
    """One decoding or decryption step in a chain."""
    plugin: str
    explanation: str
    confidence: float
    # The plugin itself, kept so the chain can be re-run for verification.
    plugin_object: object = field(default=None, repr=False, compare=False)
    # Key, shift or other values used in this step (for solve scripts).
    params: dict = field(default_factory=dict)


@dataclass
class SearchCandidate:
    """One output found by the search, with the steps that produced it."""
    data: bytes
    text: str | None
    scores: dict
    steps: list = field(default_factory=list)
    verified: bool = False
    status: str = UNSOLVED

    @property
    def quality(self):
        """The overall quality score of this result."""
        return self.scores.get("quality_score", 0.0)


@dataclass
class SearchNode:
    """A state waiting in the frontier to be expanded."""
    data: bytes
    steps: list
    scores: dict
    path_cost: int = 0
    # True when the data looks like another encoded layer (Base64, hex, ...).
    looks_encoded: bool = False
    # True when that layer also decodes to readable bytes. Many wrong
    # guesses still look like Base32, so this finds the real next layer.
    decodes_cleanly: bool = False


# ==========================================
# 2. HELPER FUNCTIONS
# ==========================================

def _digest(data):
    """Return a short fingerprint of the data, used to skip duplicates."""
    return hashlib.sha256(data).digest()


def _to_text(data):
    """Decode bytes as UTF-8, or return None when they are not valid text."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _rank_values(scores):
    """Return (quality, quadgram, printable ratio) used to compare results."""
    quadgram = scores.get("quadgram_score")
    if quadgram is None:
        quadgram = float("-inf")

    quality = scores.get("quality_score", 0.0)
    printable = scores.get("printable_ratio", 0.0)
    return quality, quadgram, printable


def _result_order(item):
    """
    Sort key for final results: flag matches first (they are proven),
    then readable (partially verified) results, then by quality.
    """
    quality, quadgram, printable = _rank_values(item.scores)
    is_readable = item.status == PARTIALLY_VERIFIED
    return (item.verified, is_readable, quality, quadgram, printable)


def _node_priority(node):
    """
    Sort key for the frontier: lower path cost first. On equal cost, prefer
    a node that looks like another encoded layer, then one whose next layer
    decodes cleanly, then the one with better text quality.
    """
    quality, quadgram, printable = _rank_values(node.scores)
    return (
        node.path_cost,
        not node.looks_encoded,
        not node.decodes_cleanly,
        -quality,
        -quadgram,
        -printable,
    )


def _plugin_params(plugin):
    """
    Copy the key or shift a plugin has just used.

    Plugins are reused for many inputs, so the values must be copied
    right after apply(), before the next input replaces them.
    """
    params = {}

    for name in ("shift", "a", "b"):
        if hasattr(plugin, name):
            params[name] = getattr(plugin, name)

    best = getattr(plugin, "best_candidate", None)
    if isinstance(best, dict):
        if "key_hex" in best:
            params["key_hex"] = best["key_hex"]
        elif "key" in best:
            params["key"] = best["key"]

    return params


def _run_plugin(plugin, text):
    """Apply a plugin and return its output as bytes, or None if it gave nothing."""
    output = plugin.apply(text)
    if isinstance(output, str):
        output = output.encode("utf-8")
    if not isinstance(output, bytes) or not output:
        return None
    return output


def _encoded_layer(generator, text):
    """
    Return (looks_encoded, decodes_cleanly) for text.

    looks_encoded: text looks like another encoding layer (Base64, hex, ...).
    decodes_cleanly: a cheap decoder for that layer gives readable bytes.
    """
    if text is None:
        return False, False
    try:
        mode = generator.detect_input_mode(text)
    except (TypeError, ValueError):
        return False, False
    if mode not in generator.ENCODED_MODES:
        return False, False
    return True, generator.decodes_cleanly(text, mode)


# ==========================================
# 3. CHECKING A RESULT
# ==========================================

def _rerun_chain(original_text, steps):
    """
    Apply every step again, starting from the original input.

    Returns the final output bytes, or None if the chain cannot be
    repeated (for example, a middle step produced non-text bytes).
    """
    current_text = original_text
    output = None

    for step in steps:
        if current_text is None or step.plugin_object is None:
            return None

        output = step.plugin_object.apply(current_text)
        if isinstance(output, str):
            output = output.encode("utf-8")
        current_text = _to_text(output)

    return output


def _label_results(results, original_text):
    """Give every result a status label (see validation/status.py)."""
    for item in results:
        reproduced = True

        # Only flag matches can become VERIFIED, so only they are re-run.
        if item.verified:
            try:
                reproduced = _rerun_chain(original_text, item.steps) == item.data
            except Exception:
                reproduced = False

        step_names = [step.plugin for step in item.steps]
        item.status = get_status(
            item.data, item.scores, item.verified, reproduced,
            step_names=step_names,
        )


# ==========================================
# 4. THE BEAM SEARCH
# ==========================================

class BeamSearch:
    """One run of the search. Keeps the limits and everything found so far."""

    def __init__(self, data, max_depth, beam_width, max_states,
                 time_budget, max_plugin_cost, pattern):
        self.original_text = data
        self.max_depth = max_depth
        self.beam_width = beam_width
        self.max_states = max_states
        self.time_budget = time_budget
        self.max_plugin_cost = max_plugin_cost
        self.pattern = pattern

        self.started = time.monotonic()
        self.generator = CandidateGenerator()

        initial_data = data.encode("utf-8")
        initial_scores = analyze_candidate(initial_data, initial_data)
        first_node = SearchNode(data=initial_data, steps=[], scores=initial_scores)

        # Nodes waiting to be explored.
        self.frontier = [first_node]
        # Fingerprints of all outputs so far, so each output is kept once.
        self.seen = {_digest(initial_data)}
        self.results = []
        self.states_examined = 0
        self.depth_reached = 0
        self.stopped_reason = "maximum depth reached"
        # Becomes True once any result clearly reads as English.
        self.found_english = False
        # Becomes True when an output matches the flag pattern.
        self.found_flag = False

    def run(self):
        """Expand the best node again and again until a stop rule is hit."""
        while self.frontier:
            if self._limit_reached():
                break

            node = self._pop_best_node()
            text = self._text_to_expand(node)
            if text is None:
                continue

            self._expand(node, text)

            # A flag match is proof, so stop at once.
            if self.found_flag:
                return
            # Every plugin for this node was still tried, so the best
            # English answer is already among the results.
            if self.found_english:
                self.stopped_reason = "readable English found"
                break
            if self._limit_reached():
                break

        # Nothing was left to explore before the depth limit was reached.
        if not self.frontier and self.depth_reached < self.max_depth:
            if self.stopped_reason == "maximum depth reached":
                self.stopped_reason = "no further candidates"

    def report(self):
        """Label the results and return the search summary."""
        _label_results(self.results, self.original_text)
        return {
            "results": sorted(self.results, key=_result_order, reverse=True),
            "states_examined": self.states_examined,
            "depth_reached": self.depth_reached,
            "stopped_reason": self.stopped_reason,
            "elapsed_seconds": time.monotonic() - self.started,
        }

    def _limit_reached(self):
        """True when the state or time limit is used up (and record which)."""
        if self.states_examined >= self.max_states:
            self.stopped_reason = "maximum state count reached"
            return True
        if time.monotonic() - self.started >= self.time_budget:
            self.stopped_reason = "time budget reached"
            return True
        return False

    def _pop_best_node(self):
        """Remove the most promising node from the frontier and return it."""
        self.frontier.sort(key=_node_priority)
        node = self.frontier.pop(0)
        self.depth_reached = max(self.depth_reached, len(node.steps))
        return node

    def _text_to_expand(self, node):
        """Return the node's text, or None if the node cannot be expanded."""
        if len(node.steps) >= self.max_depth:
            return None
        return _to_text(node.data)

    def _expand(self, node, text):
        """Try every suitable plugin on one node."""
        for candidate in self.generator.generate(text):
            if candidate["cost"] > self.max_plugin_cost:
                continue
            if self._limit_reached():
                break

            plugin = candidate["plugin"]
            self.states_examined += 1
            try:
                self._try_plugin(node, text, plugin, candidate)
            except Exception:
                # One failed plugin must not stop the rest of the search.
                continue

            if self.found_flag:
                return

    def _try_plugin(self, node, text, plugin, candidate):
        """Run one plugin on a node, save the output and queue it for later."""
        decoded = _run_plugin(plugin, text)
        if decoded is None or not self._is_new(decoded):
            return

        scores = analyze_candidate(node.data, decoded)
        step = SearchStep(
            plugin=plugin.name,
            explanation=plugin.explain(),
            confidence=candidate["confidence"],
            plugin_object=plugin,
            params=_plugin_params(plugin),
        )
        decoded_text = _to_text(decoded)
        result = SearchCandidate(
            data=decoded,
            text=decoded_text,
            scores=scores,
            steps=node.steps + [step],
            verified=self._matches_flag(decoded_text),
        )
        self.results.append(result)

        if is_likely_english_plaintext(decoded, scores):
            self.found_english = True

        new_depth = len(node.steps) + 1
        self.depth_reached = max(self.depth_reached, new_depth)

        if result.verified:
            self.found_flag = True
            self.stopped_reason = "flag pattern matched"
        elif new_depth < self.max_depth:
            self._add_to_frontier(result, node.path_cost + candidate["cost"])

    def _is_new(self, data):
        """Return True the first time this output is seen, False after that."""
        fingerprint = _digest(data)
        if fingerprint in self.seen:
            return False
        self.seen.add(fingerprint)
        return True

    def _matches_flag(self, text):
        """True when a flag pattern was given and the text contains it."""
        if self.pattern is None or text is None:
            return False
        return self.pattern.search(text) is not None

    def _add_to_frontier(self, result, path_cost):
        """Queue a result as a new node, then keep only the best beam_width nodes."""
        looks_encoded, decodes_cleanly = _encoded_layer(self.generator, result.text)
        node = SearchNode(
            data=result.data,
            steps=result.steps,
            scores=result.scores,
            path_cost=path_cost,
            looks_encoded=looks_encoded,
            decodes_cleanly=decodes_cleanly,
        )
        self.frontier.append(node)
        self.frontier.sort(key=_node_priority)
        self.frontier = self.frontier[:self.beam_width]


# ==========================================
# 5. MAIN SEARCH FUNCTION
# ==========================================

def _check_limits(max_depth, beam_width, max_states, time_budget):
    """Raise ValueError when a search limit makes no sense."""
    if not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be at least 1")
    if not isinstance(beam_width, int) or beam_width < 1:
        raise ValueError("beam_width must be at least 1")
    if not isinstance(max_states, int) or max_states < 1:
        raise ValueError("max_states must be at least 1")
    if time_budget <= 0:
        raise ValueError("time_budget must be positive")


def run_search(
    data,
    max_depth=3,
    beam_width=5,
    max_states=100,
    time_budget=5.0,
    max_plugin_cost=10,
    flag_pattern=None,
):
    """
    Search for readable plaintext through several layers of decoding and
    decryption, using a bounded best-first beam search.
    """
    validate_input(data, max_length=10_000)
    _check_limits(max_depth, beam_width, max_states, time_budget)

    pattern = None
    if flag_pattern:
        pattern = re.compile(flag_pattern)

    search = BeamSearch(
        data,
        max_depth=max_depth,
        beam_width=beam_width,
        max_states=max_states,
        time_budget=time_budget,
        max_plugin_cost=max_plugin_cost,
        pattern=pattern,
    )
    search.run()
    return search.report()
