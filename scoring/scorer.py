# ==========================================
# CIPHERMIND SCORING SYSTEM
# ==========================================

from pathlib import Path

from scoring.printable_score import calculate_printable_ratio

from scoring.quadgram_score import (
    load_quadgram_scores,
    calculate_quadgram_score
)

from scoring.entropy_score import (
    calculate_entropy,
    calculate_entropy_change
)

from scoring.word_score import calculate_word_score


# ==========================================
# 1. LOAD ENGLISH QUADGRAM DATASET
# ==========================================

# Load the dataset once, when the module is imported.
DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "english_quadgrams.txt"
QUADGRAM_SCORES, FLOOR_SCORE = load_quadgram_scores(str(DATA_FILE))

# Find the best score once too, so we do not scan the whole
# dictionary for every candidate.
BEST_QUADGRAM_SCORE = max(
    QUADGRAM_SCORES.values(),
    default=FLOOR_SCORE
)


# ==========================================
# 2. CALCULATE CANDIDATE QUALITY
# ==========================================

def calculate_quality_score(
    printable,
    word,
    quadgram
):
    """Combine the measurements into one quality number from 0 to 1.
    Weights: printable 20%, English words 30%, quadgrams 50%."""

    total_score = printable * 0.20
    total_weight = 0.20

    total_score += word * 0.30
    total_weight += 0.30

    # Without quadgram data only the first two parts can count.
    if not QUADGRAM_SCORES:
        return total_score / total_weight

    if quadgram is None:
        # Fewer than 4 letters: there is no English evidence, so this part
        # counts as zero instead of being skipped. Otherwise tiny outputs
        # such as "I':" (one real word, all printable) scored a perfect 1.0.
        total_weight += 0.50
        return total_score / total_weight

    # Scale the quadgram score so the floor is 0 and the best is 1.
    score_range = BEST_QUADGRAM_SCORE - FLOOR_SCORE

    if score_range > 0:
        quadgram_quality = (quadgram - FLOOR_SCORE) / score_range
        quadgram_quality = max(0.0, min(1.0, quadgram_quality))

        total_score += quadgram_quality * 0.50
        total_weight += 0.50

    return total_score / total_weight


# ==========================================
# 3. ANALYZE ONE DECODED CANDIDATE
# ==========================================

def analyze_candidate(
    parent_data,
    candidate_data
):
    """Measure how much candidate_data looks like readable English.
    parent_data is the input before decoding; it is used for entropy."""

    printable_ratio = calculate_printable_ratio(candidate_data)
    word_score = calculate_word_score(candidate_data)
    quadgram_score = calculate_quadgram_score(
        candidate_data,
        QUADGRAM_SCORES,
        FLOOR_SCORE
    )

    parent_entropy = calculate_entropy(parent_data)
    candidate_entropy = calculate_entropy(candidate_data)
    entropy_change = calculate_entropy_change(parent_data, candidate_data)

    quality_score = calculate_quality_score(
        printable_ratio,
        word_score,
        quadgram_score
    )

    return {
        "printable_ratio": printable_ratio,
        "word_score": word_score,
        "quadgram_score": quadgram_score,
        "quality_score": quality_score,
        "parent_entropy": parent_entropy,
        "candidate_entropy": candidate_entropy,
        "entropy_change": entropy_change
    }
