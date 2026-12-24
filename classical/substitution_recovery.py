
# ==========================================
# Substitution: Key Recovery by Hill Climbing
# ==========================================
# Start from the frequency guess. Swap two key letters at a time and
# keep the swap if the plaintext reads more like English (quadgrams).
# Restart a few times from shuffled keys, so one bad start is not fatal.

import random
import zlib

from classical.substitution import substitution_decrypt

from classical.substitution_analysis import estimate_substitution_key

from scoring.scorer import QUADGRAM_SCORES, FLOOR_SCORE

from scoring.quadgram_score import calculate_quadgram_score


def calculate_key_score(ciphertext, key):
    """Decrypt with key and return (quadgram score, plaintext)."""

    plaintext = substitution_decrypt(ciphertext, key)

    # Only the quadgram score is used. This runs thousands of times,
    # so skipping the other scores makes the attack much faster.
    score = calculate_quadgram_score(
        plaintext.encode("utf-8"),
        QUADGRAM_SCORES,
        FLOOR_SCORE
    )

    if score is None:
        score = float("-inf")

    return score, plaintext


def swap_letters(key, first, second):
    """Return a copy of key with two positions swapped."""

    letters = list(key)
    letters[first], letters[second] = letters[second], letters[first]

    return "".join(letters)


def create_random_key(original_key, number_of_swaps=5, rng=random):
    """Make a slightly different key with a few random swaps."""

    key = original_key

    for _ in range(number_of_swaps):
        first = rng.randint(0, 25)
        second = rng.randint(0, 25)
        key = swap_letters(key, first, second)

    return key


def find_best_swap(ciphertext, key, score, plaintext):
    """Try every swap of two letters in key. Returns the best
    (key, score, plaintext), or the inputs if no swap is better.
    """

    best_key = key
    best_score = score
    best_plaintext = plaintext

    for first in range(26):
        for second in range(first + 1, 26):

            new_key = swap_letters(key, first, second)
            new_score, new_plaintext = calculate_key_score(ciphertext, new_key)

            if new_score > best_score:
                best_key = new_key
                best_score = new_score
                best_plaintext = new_plaintext

    return best_key, best_score, best_plaintext


def improve_substitution_key(ciphertext, initial_key, max_rounds=10):
    """Hill climb from initial_key. Each round makes the best single swap."""

    best_key = initial_key
    best_score, best_plaintext = calculate_key_score(ciphertext, best_key)

    rounds_completed = 0

    for _ in range(max_rounds):

        new_key, new_score, new_plaintext = find_best_swap(
            ciphertext, best_key, best_score, best_plaintext
        )

        # No swap helped, so we are at the top of the hill
        if new_score <= best_score:
            break

        best_key = new_key
        best_score = new_score
        best_plaintext = new_plaintext

        rounds_completed += 1

    return {
        "key": best_key,
        "plaintext": best_plaintext,
        "quadgram_score": best_score,
        "rounds_completed": rounds_completed
    }


def check_recovery_settings(ciphertext, max_rounds, restarts, random_swaps):
    """Raise an error if the input or a setting is not valid."""

    if not isinstance(ciphertext, str):
        raise TypeError("Ciphertext must be text")

    if not ciphertext.strip():
        raise ValueError("Ciphertext cannot be empty")

    if not isinstance(restarts, int) or restarts < 1:
        raise ValueError("Restarts must be at least 1")

    if not isinstance(max_rounds, int) or max_rounds < 1:
        raise ValueError("Maximum rounds must be positive")

    if not isinstance(random_swaps, int) or random_swaps < 1:
        raise ValueError("Random swaps must be positive")


def choose_starting_key(attempt, initial_key, random_swaps, rng):
    """First try the frequency key, then slightly shuffled copies of it."""

    if attempt == 0:
        return initial_key

    return create_random_key(initial_key, random_swaps, rng)


def recover_substitution(
    ciphertext,
    max_rounds=10,
    restarts=5,
    random_swaps=5,
    good_enough=-4.35
):
    """Recover a substitution key and return the best attempt.

    good_enough: stop early at this average quadgram score. Real English
    scores about -4.1 and nearly-right keys about -4.4 to -4.5.
    """

    check_recovery_settings(ciphertext, max_rounds, restarts, random_swaps)

    initial_key = estimate_substitution_key(ciphertext)

    # Seed from the ciphertext so every run gives the same answer.
    # zlib.crc32 is the same on every run; the built-in hash() is not.
    rng = random.Random(zlib.crc32(ciphertext.encode("utf-8")))

    best_result = None

    for attempt in range(restarts):

        starting_key = choose_starting_key(attempt, initial_key, random_swaps, rng)

        result = improve_substitution_key(ciphertext, starting_key, max_rounds)
        result["attempt"] = attempt + 1

        if best_result is None or result["quadgram_score"] > best_result["quadgram_score"]:
            best_result = result

        if best_result["quadgram_score"] >= good_enough:
            break

    return best_result
