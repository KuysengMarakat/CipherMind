
# ==========================================
# Full Vigenere Attack
# ==========================================
# 1. Guess key lengths with IoC and Kasiski.
# 2. Recover a key for each guessed length.
# 3. Score each decryption and put the most English-like first.

from classical.vigenere_analysis import (
    estimate_key_lengths,
    get_letters
)

from classical.kasiski import kasiski_examination

from classical.vigenere_recovery import recover_vigenere_key

from scoring.scorer import analyze_candidate


def collect_key_lengths(ioc_results, kasiski_results):
    """Top five key lengths from IoC, then top five from Kasiski, no repeats."""

    possible_lengths = []

    for result in ioc_results[:5] + kasiski_results[:5]:
        length = result["key_length"]
        if length not in possible_lengths:
            possible_lengths.append(length)

    return possible_lengths


def scores_by_key_length(results, score_name):
    """Turn a result list into {key_length: score}."""

    scores = {}

    for result in results:
        scores[result["key_length"]] = result[score_name]

    return scores


def build_candidate(ciphertext, key_length, ioc_scores, kasiski_scores):
    """Recover the key for one key length and score the plaintext."""

    recovery = recover_vigenere_key(ciphertext, key_length)
    plaintext = recovery["plaintext"]

    scores = analyze_candidate(
        ciphertext.encode("utf-8"),
        plaintext.encode("utf-8")
    )

    return {
        "key_length": key_length,
        "key": recovery["key"],
        "plaintext": plaintext,
        "printable_ratio": scores["printable_ratio"],
        "quadgram_score": scores["quadgram_score"],
        "entropy_change": scores["entropy_change"],
        "ioc_score": ioc_scores.get(key_length, 0),
        "kasiski_score": kasiski_scores.get(key_length, 0)
    }


def quadgram_sort_value(candidate):
    """Quadgram score for sorting. A missing score sorts last."""

    if candidate["quadgram_score"] is None:
        return float("-inf")

    return candidate["quadgram_score"]


def analyze_vigenere(ciphertext, max_key_length=12):
    """Break Vigenere: guess key lengths, recover keys, best candidate first."""

    if not isinstance(ciphertext, str):
        raise TypeError("Input must be text")

    letters = get_letters(ciphertext)

    if len(letters) < 4:
        raise ValueError("Ciphertext is too short")

    # Step 1: guess key lengths in two independent ways
    ioc_results = estimate_key_lengths(ciphertext, max_key_length)
    kasiski_results = kasiski_examination(ciphertext, max_key_length=max_key_length)

    possible_lengths = collect_key_lengths(ioc_results, kasiski_results)
    ioc_scores = scores_by_key_length(ioc_results, "ioc")
    kasiski_scores = scores_by_key_length(kasiski_results, "score")

    # Step 2: recover and score a key for each length
    candidates = []

    for key_length in possible_lengths:

        # Each column needs at least two letters
        if key_length > len(letters) // 2:
            continue

        candidates.append(
            build_candidate(ciphertext, key_length, ioc_scores, kasiski_scores)
        )

    # Step 3: most English-like first
    candidates.sort(key=quadgram_sort_value, reverse=True)

    return {
        "ioc_results": ioc_results,
        "kasiski_results": kasiski_results,
        "candidates": candidates
    }
