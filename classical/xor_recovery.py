
# Import XOR decryption
from classical.xor import xor_decrypt

# Import single-byte XOR analysis
from classical.xor_analysis import (
    analyze_single_byte_xor,
    calculate_printable_ratio,
    calculate_english_score
)

# Import CipherMind scoring system
from scoring.scorer import analyze_candidate, QUADGRAM_SCORES, FLOOR_SCORE

from scoring.quadgram_score import calculate_quadgram_score


# How often each letter appears in English text (a..z), plus the space,
# which is the most common character of all.
LETTER_FREQ = [
    0.0651, 0.0124, 0.0217, 0.0349, 0.1041, 0.0198, 0.0158, 0.0493, 0.0558,
    0.0009, 0.0050, 0.0331, 0.0202, 0.0564, 0.0596, 0.0137, 0.0009, 0.0497,
    0.0515, 0.0729, 0.0225, 0.0082, 0.0171, 0.0014, 0.0145, 0.0007,
]
SPACE_FREQ = 0.1918


def column_english_score(data):
    """Score one column by how English its characters are (space included).

    Letters score by their English frequency and spaces score highest, so a
    key byte that turns letters into digits and symbols (a common wrong
    answer) loses to the right one. Unprintable bytes are penalised.
    """
    score = 0.0
    for b in data:
        if b == 32:
            score += SPACE_FREQ
        elif 97 <= b <= 122:
            score += LETTER_FREQ[b - 97]
        elif 65 <= b <= 90:
            # English text is mostly lowercase. A key byte that is off by
            # one bit only swaps letter case, so prefer the lowercase one.
            score += LETTER_FREQ[b - 65] * 0.6
        elif 33 <= b <= 126 or b in (9, 10, 13):
            score += 0.002
        else:
            score -= 0.5
    return score


def best_key_byte(column):
    """The key byte that makes this column read most like English text."""
    return max(range(256), key=lambda k: column_english_score(bytes(c ^ k for c in column)))


def xor_text_fitness(plaintext):
    """English-likeness of a whole decryption (higher is better).

    Quadgram score of the letters, minus penalties for bytes that are not
    printable and for bytes that are not letters or spaces, so readable
    text wins over symbol-heavy junk with English-looking fragments.
    """
    size = max(len(plaintext), 1)
    printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in plaintext)
    # Letters and spaces make up most of real English text.
    wordlike = sum(b == 32 or 65 <= b <= 90 or 97 <= b <= 122 for b in plaintext)
    quadgram = calculate_quadgram_score(plaintext, QUADGRAM_SCORES, FLOOR_SCORE)
    if quadgram is None:
        quadgram = FLOOR_SCORE
    return quadgram - 10 * (1 - printable / size) - 4 * (1 - wordlike / size)


def refine_xor_key(ciphertext, key, rounds=2):
    """
    Improve a repeating XOR key by hill climbing (like Vigenere).

    Per-column letter statistics are unreliable on short text, so for each
    key position try every byte that keeps that column printable, and keep
    the one that makes the whole decryption read most like English.
    """
    sample = ciphertext[:400]
    key = list(key)
    best = xor_text_fitness(xor_decrypt(sample, bytes(key)))

    for _ in range(rounds):
        improved = False
        for position in range(len(key)):
            column = sample[position::len(key)]
            for value in range(256):
                if value == key[position]:
                    continue
                # Skip bytes that would make this column unreadable.
                if not all(32 <= c ^ value <= 126 or c ^ value in (9, 10, 13) for c in column):
                    continue
                trial = key.copy()
                trial[position] = value
                score = xor_text_fitness(xor_decrypt(sample, bytes(trial)))
                if score > best:
                    best, key, improved = score, trial, True
        if not improved:
            break

    return bytes(key)


# ==========================================
# 1. Normalize Repeating XOR Key
# ==========================================

def normalize_repeating_key(key):

    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")

    if not key:
        raise ValueError("Key cannot be empty")

    # Try possible shorter key lengths
    for length in range(1, len(key) + 1):

        # The key must divide evenly
        if len(key) % length != 0:
            continue

        # Extract possible shorter key
        short_key = key[:length]

        # Check whether it reproduces the original key
        repeated_key = short_key * (len(key) // length)

        if repeated_key == key:
            return short_key

    return key


# ==========================================
# 2. Calculate Hamming Distance
# ==========================================

def calculate_hamming_distance(first, second):

    if len(first) != len(second):
        raise ValueError("Both blocks must have equal length")

    distance = 0

    for index in range(len(first)):

        difference = first[index] ^ second[index]

        distance += bin(difference).count("1")

    return distance


# ==========================================
# 3. Estimate Possible Key Lengths
# ==========================================

def estimate_xor_key_lengths(ciphertext, max_key_length=12):

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(max_key_length, int) or max_key_length < 1:
        raise ValueError("Maximum key length must be positive")

    if len(ciphertext) < 4:
        return []

    results = []

    # Try different possible key lengths
    for key_length in range(1, max_key_length + 1):

        if key_length * 2 > len(ciphertext):
            continue

        blocks = []

        # Divide ciphertext into equal-sized blocks
        for position in range(
            0,
            len(ciphertext) - key_length + 1,
            key_length
        ):

            block = ciphertext[position:position + key_length]

            blocks.append(block)

            # More blocks give a far more reliable average distance.
            # (Four blocks was too few and often picked a multiple of
            # the real key length.)
            if len(blocks) == 20:
                break

        total_distance = 0
        comparisons = 0

        # Compare every pair of blocks
        for first_index in range(len(blocks)):

            for second_index in range(
                first_index + 1,
                len(blocks)
            ):

                distance = calculate_hamming_distance(
                    blocks[first_index],
                    blocks[second_index]
                )

                total_distance += distance / key_length

                comparisons += 1

        if comparisons == 0:
            continue

        average_distance = total_distance / comparisons

        results.append({
            "key_length": key_length,
            "distance": round(average_distance, 4)
        })

    # Smaller distances are more promising
    results.sort(
        key=lambda item: item["distance"]
    )

    return results


# ==========================================
# 4. Recover Repeating XOR Key
# ==========================================

def recover_repeating_xor_key(ciphertext, key_length):

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(key_length, int) or key_length < 1:
        raise ValueError("Key length must be positive")

    if key_length * 2 > len(ciphertext):
        raise ValueError("Ciphertext is too short for this key length")

    key_values = []

    # Recover each individual key byte
    for position in range(key_length):

        group = ciphertext[position::key_length]

        # Pick the byte that makes this column most English-like
        key_values.append(best_key_byte(group))

    # Reconstruct the complete key, then refine it on the whole text
    recovered_key = refine_xor_key(ciphertext, bytes(key_values))

    # Normalize repeated key
    key = normalize_repeating_key(recovered_key)

    # Decrypt using normalized key
    plaintext = xor_decrypt(
        ciphertext,
        key
    )

    return {

        "key": key,

        "key_hex": key.hex(),

        "key_length": len(key),

        "estimated_key_length": key_length,

        "plaintext": plaintext,

        "printable_ratio": calculate_printable_ratio(
            plaintext
        ),

        "english_score": calculate_english_score(
            plaintext
        )

    }


# ==========================================
# 5. Automatically Analyze Repeating XOR
# ==========================================

def analyze_repeating_key_xor(
    ciphertext,
    max_key_length=12,
    top_key_lengths=5
):

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(top_key_lengths, int) or top_key_lengths < 1:
        raise ValueError("top_key_lengths must be positive")

    # STEP 1: Estimate possible key lengths
    key_lengths = estimate_xor_key_lengths(
        ciphertext,
        max_key_length
    )

    # Select promising key lengths
    key_lengths = key_lengths[:top_key_lengths]

    candidates = []

    # STEP 2: Recover possible keys
    for item in key_lengths:

        estimated_length = item["key_length"]

        result = recover_repeating_xor_key(
            ciphertext,
            estimated_length
        )

        # STEP 3: Evaluate complete plaintext
        scores = analyze_candidate(
            ciphertext,
            result["plaintext"]
        )

        # Keep both key lengths
        result["estimated_key_length"] = estimated_length

        # Use normalized key length as the actual key length
        result["key_length"] = len(result["key"])

        result["distance"] = item["distance"]

        result["quality_score"] = scores["quality_score"]

        result["word_score"] = scores["word_score"]

        result["quadgram_score"] = scores["quadgram_score"]

        result["scores"] = scores

        candidates.append(result)

    # STEP 4: Rank complete plaintext candidates
    def ranking_score(candidate):

        quadgram = candidate["quadgram_score"]

        if quadgram is None:
            quadgram = float("-inf")

        return (
            round(candidate["quality_score"], 3),
            candidate["printable_ratio"],
            quadgram,
            -candidate["key_length"],  # on a tie, the shorter key wins
            -candidate["distance"]
        )

    candidates.sort(
        key=ranking_score,
        reverse=True
    )

    return candidates
