# ==========================================
# CIPHERMIND CORE PIPELINE
# ==========================================
# Runs every suitable plugin once on the input (a single layer, no search).

from candidates.candidate_generation import CandidateGenerator
from core.models import CandidateResult
from scoring.scorer import analyze_candidate
from scoring.ranking import rank_candidates
from scoring.plaintext_detection import is_likely_english_plaintext
from validation.input import validate_input


# ==========================================
# 1. REMOVE DUPLICATE RESULTS
# ==========================================

def remove_duplicates(results):
    """Keep only the first result for each output. Failed results are always kept."""
    unique_results = []
    seen_outputs = set()

    for result in results:
        decoded = result.decoded_data

        if result.error or not isinstance(decoded, bytes):
            unique_results.append(result)
        elif decoded not in seen_outputs:
            seen_outputs.add(decoded)
            unique_results.append(result)

    return unique_results


# ==========================================
# 2. VALIDATE EXECUTION CONFIGURATION
# ==========================================

def validate_execution_config(max_plugin_cost):
    """Raise ValueError unless max_plugin_cost is a whole number of 0 or more."""
    # bool is a subclass of int in Python, so True/False are refused here.
    if (
        isinstance(max_plugin_cost, bool)
        or not isinstance(max_plugin_cost, int)
        or max_plugin_cost < 0
    ):
        raise ValueError("max_plugin_cost must be a non-negative integer")


# ==========================================
# 3. CREATE ORIGINAL PLAINTEXT RESULT
# ==========================================

def create_original_plaintext_result(original_data, scores):
    """Build the result used when the input is already readable English."""
    return CandidateResult(
        plugin_name="Original Plaintext",
        confidence=1.0,
        cost=0,
        decoded_data=original_data,
        scores=scores,
        explanation=(
            "Original input was identified as readable "
            "English plaintext. No decryption was required."
        ),
    )


# ==========================================
# 4. RUN ONE PLUGIN
# ==========================================

def run_candidate(candidate, data, original_data):
    """Run one plugin on the input and store its output and scores, or its error."""
    plugin = candidate["plugin"]
    result = CandidateResult(
        plugin_name=plugin.name,
        confidence=candidate["confidence"],
        cost=candidate["cost"],
    )

    try:
        decoded = plugin.apply(data)
        if isinstance(decoded, str):
            decoded = decoded.encode("utf-8")
        if not isinstance(decoded, bytes):
            raise TypeError("Plugin must return bytes or text")

        result.decoded_data = decoded
        result.scores = analyze_candidate(original_data, decoded)
        result.explanation = plugin.explain()
    except Exception as error:
        # A broken plugin is reported in its result instead of stopping the run.
        result.error = str(error)

    return result


# ==========================================
# 5. MAIN CIPHERMIND PROCESSING FUNCTION
# ==========================================

def run_pipeline(data, threshold=0.50, max_plugin_cost=10):
    """
    Try every suitable plugin once and return the ranked, unique results.
    Input that is already readable English is returned as it is.
    """
    validate_input(data)
    validate_execution_config(max_plugin_cost)

    original_data = data.encode("utf-8")
    generator = CandidateGenerator(threshold=threshold)

    # Detect the input type first, so encoded text is never taken for plaintext.
    input_mode = generator.detect_input_mode(data, max_plugin_cost=max_plugin_cost)

    if input_mode == "plaintext":
        original_scores = analyze_candidate(original_data, original_data)
        if is_likely_english_plaintext(original_data, original_scores):
            return [create_original_plaintext_result(original_data, original_scores)]

    candidates = generator.generate(data, max_plugin_cost=max_plugin_cost)

    results = []
    for candidate in candidates:
        if candidate["cost"] > max_plugin_cost:
            continue
        results.append(run_candidate(candidate, data, original_data))

    ranked_results = rank_candidates(results)
    return remove_duplicates(ranked_results)
