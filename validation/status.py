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
    """
    True for a clean, readable result produced only by keyless decoding.

    Decoding has no key, so nothing was guessed: any readable text counts,
    including names, passwords and IDs, not only dictionary words. The one
    exception is a result that still looks like another encoding (for
    example Base64 inside hex): that is a middle layer, not the answer.
    """
    if not step_names or any(name not in KEYLESS_DECODERS for name in step_names):
        return False
    if not isinstance(data, bytes):
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if sum(ch.isalnum() for ch in text) < 2:
        return False
    if scores.get("printable_ratio", 0.0) < 0.95:
        return False
    # Reversing always gives readable characters back, so a reversed
    # result only counts when it is made of real words.
    if "Reverse" in step_names and scores.get("word_score", 0.0) < 0.5:
        return False
    return not _looks_like_another_layer(text)


def _looks_like_another_layer(text):
    """True when text is itself a recognisable encoding.

    Very short text (under 8 characters) such as "Hi" is often valid Base32
    or Base64 by coincidence, and real encoded layers are longer, so short
    text is never treated as another layer.
    """
    if len(text.strip()) < 8:
        return False
    # Imported here to avoid a circular import at module load.
    from candidates.candidate_generation import CandidateGenerator

    try:
        mode = CandidateGenerator().detect_input_mode(text)
    except (TypeError, ValueError):
        return False
    return mode in CandidateGenerator.ENCODED_MODES


def get_status(data, scores, flag_matched, chain_reproduced=True, step_names=None):
    """Return VERIFIED, PARTIALLY VERIFIED or UNSOLVED for one result."""

    if flag_matched and chain_reproduced:
        return VERIFIED

    if isinstance(data, bytes) and is_likely_english_plaintext(data, scores):
        return PARTIALLY_VERIFIED

    if is_clean_decode(data, scores, step_names):
        return PARTIALLY_VERIFIED

    return UNSOLVED
