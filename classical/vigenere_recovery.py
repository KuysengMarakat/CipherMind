
# ==========================================
# Vigenere Key Recovery
# ==========================================
# Once the key length is known, each column of letters is a Caesar
# cipher. We guess each key letter with letter frequencies, then
# improve the whole key with quadgram scores.

from classical.vigenere import vigenere_decrypt

from classical.vigenere_analysis import get_letters

from scoring.scorer import QUADGRAM_SCORES, FLOOR_SCORE

from scoring.quadgram_score import calculate_quadgram_score


# How often each letter A-Z appears in English text
ENGLISH_FREQUENCIES = [
    0.08167, 0.01492, 0.02782, 0.04253, 0.12702,
    0.02228, 0.02015, 0.06094, 0.06966, 0.00153,
    0.00772, 0.04025, 0.02406, 0.06749, 0.07507,
    0.01929, 0.00095, 0.05987, 0.06327, 0.09056,
    0.02758, 0.00978, 0.02360, 0.00150, 0.01974,
    0.00074
]


def find_best_shift(text):
    """Find the Caesar shift of an upper-case column with the chi-squared test.

    Chi-squared measures how far the letter counts are from English;
    the shift with the smallest value is the best guess.
    """

    counts = [0] * 26

    for char in text:
        counts[ord(char) - ord("A")] += 1

    total = len(text)

    best_shift = 0
    best_score = float("inf")

    for shift in range(26):

        score = 0

        for position in range(26):
            expected = ENGLISH_FREQUENCIES[position] * total

            # Plain letter "position" was shifted to this cipher letter
            observed = counts[(position + shift) % 26]

            score += ((observed - expected) ** 2) / expected

        if score < best_score:
            best_score = score
            best_shift = shift

    return best_shift


def english_fitness(text):
    """Average quadgram score of text (higher means more English-like)."""

    score = calculate_quadgram_score(
        text.encode("utf-8"),
        QUADGRAM_SCORES,
        FLOOR_SCORE
    )

    if score is None:
        return float("-inf")

    return score


def refine_vigenere_key(ciphertext, key, rounds=2):
    """Improve a key by hill climbing: try all 26 letters at each position
    and keep any change that makes the decryption more English-like.
    """

    # 400 characters are enough to judge English and keep long texts fast.
    # The sample starts at the beginning, so the key stays lined up.
    ciphertext = ciphertext[:400]

    key = list(key)
    best_score = english_fitness(vigenere_decrypt(ciphertext, "".join(key)))

    for _ in range(rounds):

        improved = False

        for position in range(len(key)):
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":

                trial = key.copy()
                trial[position] = letter

                score = english_fitness(vigenere_decrypt(ciphertext, "".join(trial)))

                if score > best_score:
                    best_score = score
                    key = trial
                    improved = True

        # Changing one letter can help another, so repeat until nothing changes
        if not improved:
            break

    return "".join(key)


def shortest_repeating_key(key):
    """Return the shortest key that repeats to form key (LEMONLEMON -> LEMON)."""

    for length in range(1, len(key) + 1):
        if len(key) % length == 0:
            if key[:length] * (len(key) // length) == key:
                return key[:length]

    return key


def check_recovery_input(ciphertext, key_length):
    """Check the inputs and return the letters of the ciphertext."""

    if not isinstance(ciphertext, str):
        raise TypeError("Input must be text")

    if not isinstance(key_length, int) or isinstance(key_length, bool):
        raise TypeError("Key length must be an integer")

    if key_length < 1:
        raise ValueError("Key length must be positive")

    letters = get_letters(ciphertext)

    if not letters:
        raise ValueError("No English letters found")

    if key_length > len(letters):
        raise ValueError("Key length is too large")

    return letters


def guess_key_by_frequency(letters, key_length):
    """Guess each key letter from the letter counts of its column."""

    key = ""

    for position in range(key_length):
        column = letters[position::key_length]
        shift = find_best_shift(column)
        key += chr(shift + ord("A"))

    return key


def recover_vigenere_key(ciphertext, key_length):
    """Recover the key for a given key length. Returns {"key", "plaintext"}."""

    letters = check_recovery_input(ciphertext, key_length)

    recovered_key = guess_key_by_frequency(letters, key_length)

    # Frequency counts are weak on short columns, so improve the key with
    # quadgrams, then remove repeats ("LEMONLEMON" becomes "LEMON")
    recovered_key = refine_vigenere_key(ciphertext, recovered_key)
    recovered_key = shortest_repeating_key(recovered_key)

    return {
        "key": recovered_key,
        "plaintext": vigenere_decrypt(ciphertext, recovered_key)
    }
