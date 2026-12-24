
# ==========================================
# Repeating-key XOR Recovery
# ==========================================
# 1. Guess the key length with Hamming distance.
# 2. Split the bytes into columns: one column per key byte.
# 3. Each column is single-byte XOR, so pick the most English byte.
# 4. Improve the whole key and score the plaintext.

from classical.xor import xor_decrypt

from classical.xor_analysis import (
    calculate_printable_ratio,
    calculate_english_score,
    decrypt_single_byte_xor
)

from scoring.scorer import analyze_candidate, QUADGRAM_SCORES, FLOOR_SCORE

from scoring.quadgram_score import calculate_quadgram_score


# How often each letter a-z appears in English text, plus the space,
# which is the most common character of all
LETTER_FREQ = [
    0.0651, 0.0124, 0.0217, 0.0349, 0.1041, 0.0198, 0.0158, 0.0493, 0.0558,
    0.0009, 0.0050, 0.0331, 0.0202, 0.0564, 0.0596, 0.0137, 0.0009, 0.0497,
    0.0515, 0.0729, 0.0225, 0.0082, 0.0171, 0.0014, 0.0145, 0.0007,
]
SPACE_FREQ = 0.1918


# ==========================================
# 1. Score English-like Bytes
# ==========================================

def is_printable_byte(byte):
    """True for printable ASCII, tab and newline."""

    return 32 <= byte <= 126 or byte in (9, 10, 13)


def is_letter_or_space(byte):
    """True for A-Z, a-z and space."""

    return byte == 32 or 65 <= byte <= 90 or 97 <= byte <= 122


def column_english_score(data):
    """Score one column by how English its characters are (higher is better).

    Spaces score highest and letters score by their English frequency,
    so a key byte that turns letters into digits and symbols loses.
    """

    score = 0.0

    for b in data:
        if b == 32:
            score += SPACE_FREQ
        elif 97 <= b <= 122:
            score += LETTER_FREQ[b - 97]
        elif 65 <= b <= 90:
            # Most English text is lower case. A key byte that is wrong by
            # one bit only changes the case, so prefer lower case.
            score += LETTER_FREQ[b - 65] * 0.6
        elif 33 <= b <= 126 or b in (9, 10, 13):
            score += 0.002
        else:
            score -= 0.5      # unprintable byte

    return score


def xor_text_fitness(plaintext):
    """English-likeness of a whole decryption (higher is better).

    Quadgram score, minus penalties for unprintable bytes and for bytes
    that are not letters or spaces (real English is mostly letters and spaces).
    """

    size = max(len(plaintext), 1)
    printable = 0
    wordlike = 0

    for byte in plaintext:
        if is_printable_byte(byte):
            printable += 1
        if is_letter_or_space(byte):
            wordlike += 1

    quadgram = calculate_quadgram_score(plaintext, QUADGRAM_SCORES, FLOOR_SCORE)

    if quadgram is None:
        quadgram = FLOOR_SCORE

    return quadgram - 10 * (1 - printable / size) - 4 * (1 - wordlike / size)


# ==========================================
# 2. Normalize Repeating XOR Key
# ==========================================

def normalize_repeating_key(key):
    """Return the shortest key that repeats to form key (b"abcabc" -> b"abc")."""

    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")

    if not key:
        raise ValueError("Key cannot be empty")

    for length in range(1, len(key) + 1):

        # A shorter key must fit a whole number of times
        if len(key) % length != 0:
            continue

        short_key = key[:length]

        if short_key * (len(key) // length) == key:
            return short_key

    return key


# ==========================================
# 3. Calculate Hamming Distance
# ==========================================

def calculate_hamming_distance(first, second):
    """Number of bits that differ between two equal-length byte blocks."""

    if len(first) != len(second):
        raise ValueError("Both blocks must have equal length")

    distance = 0

    for index in range(len(first)):
        difference = first[index] ^ second[index]
        distance += bin(difference).count("1")

    return distance


# ==========================================
# 4. Estimate Possible Key Lengths
# ==========================================
# Blocks encrypted with the same key bytes differ in fewer bits
# (English vs English) than blocks with mismatched key bytes.
# So the right key length gives the smallest average distance.

def split_into_blocks(ciphertext, key_length, max_blocks=20):
    """Cut the start of the ciphertext into blocks of key_length bytes."""

    blocks = []

    for position in range(0, len(ciphertext) - key_length + 1, key_length):

        blocks.append(ciphertext[position:position + key_length])

        # 20 blocks give a reliable average; 4 often picked a multiple
        # of the real key length
        if len(blocks) == max_blocks:
            break

    return blocks


def average_block_distance(blocks, key_length):
    """Average Hamming distance per byte over every pair of blocks.

    Returns None if there are fewer than two blocks.
    """

    total_distance = 0
    comparisons = 0

    for first_index in range(len(blocks)):
        for second_index in range(first_index + 1, len(blocks)):

            distance = calculate_hamming_distance(blocks[first_index], blocks[second_index])

            total_distance += distance / key_length
            comparisons += 1

    if comparisons == 0:
        return None

    return total_distance / comparisons


def estimate_xor_key_lengths(ciphertext, max_key_length=12):
    """Score key lengths 1 to max_key_length. Smallest distance (best) first."""

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(max_key_length, int) or max_key_length < 1:
        raise ValueError("Maximum key length must be positive")

    if len(ciphertext) < 4:
        return []

    results = []

    for key_length in range(1, max_key_length + 1):

        # We need at least two blocks to compare
        if key_length * 2 > len(ciphertext):
            continue

        blocks = split_into_blocks(ciphertext, key_length)
        average_distance = average_block_distance(blocks, key_length)

        if average_distance is None:
            continue

        results.append({
            "key_length": key_length,
            "distance": round(average_distance, 4)
        })

    results.sort(key=lambda item: item["distance"])

    return results


# ==========================================
# 5. Recover Repeating XOR Key
# ==========================================

def best_key_byte(column):
    """The key byte (0-255) that makes this column read most like English.

    On a tie the smallest byte wins.
    """

    best_byte = 0
    best_score = float("-inf")

    for key_byte in range(256):

        score = column_english_score(decrypt_single_byte_xor(column, key_byte))

        if score > best_score:
            best_score = score
            best_byte = key_byte

    return best_byte


def column_stays_printable(column, value):
    """True if XOR with value keeps every byte of the column printable."""

    for byte in column:
        if not is_printable_byte(byte ^ value):
            return False

    return True


def refine_xor_key(ciphertext, key, rounds=2):
    """Improve a key by hill climbing (like Vigenere): try other bytes at each
    position and keep any change that makes the whole text more English.
    """

    # 400 bytes are enough to judge English and keep long inputs fast
    sample = ciphertext[:400]

    key = list(key)
    best_score = xor_text_fitness(xor_decrypt(sample, bytes(key)))

    for _ in range(rounds):

        improved = False

        for position in range(len(key)):

            column = sample[position::len(key)]

            for value in range(256):

                # Skip the current byte and bytes that make the column unreadable
                if value == key[position] or not column_stays_printable(column, value):
                    continue

                trial = key.copy()
                trial[position] = value
                score = xor_text_fitness(xor_decrypt(sample, bytes(trial)))

                if score > best_score:
                    best_score = score
                    key = trial
                    improved = True

        if not improved:
            break

    return bytes(key)


def recover_repeating_xor_key(ciphertext, key_length):
    """Recover the key for one key length and decrypt the ciphertext."""

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(key_length, int) or key_length < 1:
        raise ValueError("Key length must be positive")

    if key_length * 2 > len(ciphertext):
        raise ValueError("Ciphertext is too short for this key length")

    # Every key_length-th byte was XORed with the same key byte
    key_values = []

    for position in range(key_length):
        column = ciphertext[position::key_length]
        key_values.append(best_key_byte(column))

    recovered_key = refine_xor_key(ciphertext, bytes(key_values))

    key = normalize_repeating_key(recovered_key)
    plaintext = xor_decrypt(ciphertext, key)

    return {
        "key": key,
        "key_hex": key.hex(),
        "key_length": len(key),
        "estimated_key_length": key_length,
        "plaintext": plaintext,
        "printable_ratio": calculate_printable_ratio(plaintext),
        "english_score": calculate_english_score(plaintext)
    }


# ==========================================
# 6. Automatically Analyze Repeating XOR
# ==========================================

def add_candidate_scores(result, length_guess, ciphertext):
    """Add the key length guess and the full plaintext scores to a result."""

    scores = analyze_candidate(ciphertext, result["plaintext"])

    result["estimated_key_length"] = length_guess["key_length"]

    # After normalizing, the real key can be shorter than the guess
    result["key_length"] = len(result["key"])

    result["distance"] = length_guess["distance"]
    result["quality_score"] = scores["quality_score"]
    result["word_score"] = scores["word_score"]
    result["quadgram_score"] = scores["quadgram_score"]
    result["scores"] = scores


def repeating_xor_rank(candidate):
    """Sort key (used with reverse=True): quality, then printable, then quadgram.

    On a tie the shorter key wins, then the smaller distance.
    """

    quadgram = candidate["quadgram_score"]

    if quadgram is None:
        quadgram = float("-inf")

    return (
        round(candidate["quality_score"], 3),
        candidate["printable_ratio"],
        quadgram,
        -candidate["key_length"],
        -candidate["distance"]
    )


def analyze_repeating_key_xor(
    ciphertext,
    max_key_length=12,
    top_key_lengths=5
):
    """Try the best key length guesses and return all candidates, best first."""

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if not isinstance(top_key_lengths, int) or top_key_lengths < 1:
        raise ValueError("top_key_lengths must be positive")

    length_guesses = estimate_xor_key_lengths(ciphertext, max_key_length)

    candidates = []

    for length_guess in length_guesses[:top_key_lengths]:

        result = recover_repeating_xor_key(ciphertext, length_guess["key_length"])
        add_candidate_scores(result, length_guess, ciphertext)
        candidates.append(result)

    candidates.sort(key=repeating_xor_rank, reverse=True)

    return candidates
