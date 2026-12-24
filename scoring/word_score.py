"""
CipherMind English Vocabulary Scoring.

Measures how many recognized English words appear
in a decoded candidate.
"""

import re
from pathlib import Path


# ==========================================
# 1. CONFIGURATION
# ==========================================

DATA_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "english_words.txt"
)

# A word is letters, and may contain an apostrophe such as "don't".
WORD_PATTERN = re.compile(
    r"[A-Za-z]+(?:'[A-Za-z]+)*"
)


# ==========================================
# 2. FALLBACK VOCABULARY
# ==========================================

FALLBACK_WORDS = {
    "A", "ABOUT", "AFTER", "AGAIN", "ALL",
    "ALSO", "AM", "AN", "AND", "ANY",
    "ARE", "AS", "AT", "BACK", "BE",
    "BECAUSE", "BEEN", "BEFORE", "BUT", "BY",
    "CAN", "COME", "COULD", "DAY", "DID",
    "DO", "DOWN", "EACH", "EVEN", "EVERY",
    "FIND", "FIRST", "FOR", "FROM", "GET",
    "GIVE", "GO", "GOOD", "HAD", "HAS",
    "HAVE", "HE", "HER", "HERE", "HIM",
    "HIS", "HOW", "I", "IF", "IN",
    "INTO", "IS", "IT", "ITS", "JUST",
    "KNOW", "LIKE", "LOOK", "MAKE", "MANY",
    "ME", "MORE", "MOST", "MY", "NEW",
    "NO", "NOT", "NOW", "OF", "ON",
    "ONE", "ONLY", "OR", "OUR", "OUT",
    "OVER", "PEOPLE", "SAY", "SEE", "SHE",
    "SO", "SOME", "TAKE", "THAN", "THAT",
    "THE", "THEM", "THEN", "THERE", "THEY",
    "THIS", "TIME", "TO", "TWO", "UP",
    "USE", "VERY", "WANT", "WAS", "WAY",
    "WE", "WELL", "WERE", "WHAT", "WHEN",
    "WHERE", "WHICH", "WHO", "WILL", "WITH",
    "WORK", "WOULD", "YOU", "YOUR",
    "HELLO", "WORLD", "ATTACK", "SECRET",
    "MESSAGE", "DAWN"
}


# ==========================================
# 3. LOAD ENGLISH VOCABULARY
# ==========================================

def load_english_words(file_path=DATA_FILE):
    """Load the word list as a set of lower-case words. Use the small
    fallback list if the file is missing or empty."""

    words = set()

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                # Skip empty lines and "#" comment lines.
                if line.strip() and not line.startswith("#"):
                    words.add(line.strip().casefold())

    except OSError:
        words = set()

    if words:
        return words

    return {word.casefold() for word in FALLBACK_WORDS}


# Load the dictionary once, not again for every candidate.
COMMON_WORDS = load_english_words()


# ==========================================
# 4. CHECK ONE WORD
# ==========================================

# The dictionary file contains every single letter and many rare
# two-letter entries. Leftover pieces of leetspeak flags (for
# example "y", "e" and "s" in "y4l3e5") would then count as English.
# Very short words are therefore checked against small fixed lists.

ONE_LETTER_WORDS = {"a", "i"}

TWO_LETTER_WORDS = {
    "am", "an", "as", "at", "be", "by", "do", "go",
    "he", "hi", "if", "in", "is", "it", "me", "my",
    "no", "of", "oh", "ok", "on", "or", "so", "to",
    "up", "us", "we"
}


def is_english_word(word):
    """Return True if a lower-case word counts as real English."""

    if len(word) == 1:
        return word in ONE_LETTER_WORDS

    if len(word) == 2:
        return word in TWO_LETTER_WORDS

    return word in COMMON_WORDS


# ==========================================
# 5. CALCULATE ENGLISH WORD SCORE
# ==========================================

def calculate_word_score(data):
    """Return the share of words in the text that are real English,
    from 0.0 (none) to 1.0 (all)."""

    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return 0.0

    words = WORD_PATTERN.findall(text.casefold())

    if not words:
        return 0.0

    matched_words = 0

    for word in words:
        if is_english_word(word):
            matched_words += 1

    return matched_words / len(words)
