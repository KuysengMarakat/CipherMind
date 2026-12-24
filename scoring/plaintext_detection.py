import re

from scoring.scorer import analyze_candidate


# ==========================================
# PLAINTEXT DETECTION CONFIGURATION
# ==========================================

MIN_ENGLISH_LETTERS = 8
MIN_WORD_COUNT = 2

MIN_PRINTABLE_RATIO = 0.95
MIN_WORD_SCORE = 0.60
MIN_QUALITY_SCORE = 0.75
MIN_QUADGRAM_SCORE = -7.0
MIN_LETTER_SPACE_RATIO = 0.75


# ==========================================
# 1. QUICK CHECKS ON THE TEXT
# ==========================================

def _has_english_shape(text):
    """Cheap checks done before the slower scoring: enough letters,
    enough words, and mostly letters and spaces."""

    words = re.findall(r"[A-Za-z]+", text)

    letter_count = 0

    for word in words:
        letter_count += len(word)

    # Very short input is too ambiguous to call English.
    if letter_count < MIN_ENGLISH_LETTERS:
        return False

    if len(words) < MIN_WORD_COUNT:
        return False

    # Real English is mostly letters and spaces. Junk that happens to
    # contain English-looking letter fragments is mostly symbols.
    letters_and_spaces = 0

    for char in text:
        if char.isalpha() or char == " ":
            letters_and_spaces += 1

    return letters_and_spaces / len(text) >= MIN_LETTER_SPACE_RATIO


# ==========================================
# 2. CHECKS ON THE SCORES
# ==========================================

def _scores_look_english(scores):
    """Return True if every score passes its English threshold."""

    printable = scores.get("printable_ratio", 0.0)
    word = scores.get("word_score", 0.0)
    quality = scores.get("quality_score", 0.0)
    quadgram = scores.get("quadgram_score")

    # No quadgram score means there were fewer than 4 letters.
    if quadgram is None:
        return False

    return (
        printable >= MIN_PRINTABLE_RATIO
        and word >= MIN_WORD_SCORE
        and quality >= MIN_QUALITY_SCORE
        and quadgram >= MIN_QUADGRAM_SCORE
    )


# ==========================================
# 3. DETECT ORIGINAL ENGLISH PLAINTEXT
# ==========================================

def is_likely_english_plaintext(data, scores=None):
    """Return True if the bytes are likely readable English plaintext.
    This is a heuristic guess, not cryptographic proof."""

    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False

    if not _has_english_shape(text):
        return False

    # The caller may pass scores it already has, to save time.
    if scores is None:
        scores = analyze_candidate(data, data)

    return _scores_look_english(scores)
