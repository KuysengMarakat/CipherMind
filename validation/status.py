"""
Result status labels for CipherMind (proposal Section 3.5).

VERIFIED            A hard check passed (a flag pattern matched) and
                    re-running the whole chain from the original input
                    reproduces the same output.
PARTIALLY VERIFIED  The output reads like English, but no hard check
                    confirms it.
UNSOLVED            Neither of the above. The best leads are still shown.
"""

from scoring.plaintext_detection import is_likely_english_plaintext

VERIFIED = "VERIFIED"
PARTIALLY_VERIFIED = "PARTIALLY VERIFIED"
UNSOLVED = "UNSOLVED"

STATUS_MEANING = {
    VERIFIED: "flag pattern matched and the chain was re-run successfully",
    PARTIALLY_VERIFIED: "reads like English, but no flag or other hard check confirms it",
    UNSOLVED: "no convincing result within the search limits",
}


# Steps that only decode a public format. They have no key, so nothing
# was guessed: a clean, readable result from them is trustworthy even
# when it is too short for the full English test (for example "Hello").
KEYLESS_DECODERS = {
    "Hexadecimal", "Base64", "Base32", "Base58", "Base85", "Binary",
    "Octal", "Decimal", "URL encoding", "HTML entities", "Morse code",
    "Base64 + decompress", "Hex + decompress", "Reverse",
}


def is_clean_decode(data, scores, step_names):
    """True for readable words produced only by keyless decoding steps."""
    if not step_names or any(name not in KEYLESS_DECODERS for name in step_names):
        return False
    if not isinstance(data, bytes):
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    letters = sum(ch.isalpha() for ch in text)
    return (
        letters >= 2
        and scores.get("printable_ratio", 0.0) >= 0.95
        and scores.get("word_score", 0.0) >= 0.5
    )


def get_status(data, scores, flag_matched, chain_reproduced=True, step_names=None):
    """Return VERIFIED, PARTIALLY VERIFIED or UNSOLVED for one result."""

    if flag_matched and chain_reproduced:
        return VERIFIED

    if isinstance(data, bytes) and is_likely_english_plaintext(data, scores):
        return PARTIALLY_VERIFIED

    if is_clean_decode(data, scores, step_names):
        return PARTIALLY_VERIFIED

    return UNSOLVED
