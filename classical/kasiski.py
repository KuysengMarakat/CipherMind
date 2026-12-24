
# ==========================================
# Vigenere Key Length: Kasiski Examination
# ==========================================
# When the same plaintext words line up with the same part of the key,
# they make the same ciphertext. The distance between two repeats is
# then a multiple of the key length, so common factors of the
# distances are good key length guesses.


def clean_text(text):
    """Keep only the English letters of the text, in upper case."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    result = ""

    for char in text:
        if char.isascii() and char.isalpha():
            result += char.upper()

    return result


def find_repeated_sequences(ciphertext, min_length=3, max_length=5):
    """Find letter sequences that appear two or more times.

    Returns {sequence: [start positions]}.
    """

    letters = clean_text(ciphertext)
    repeated = {}

    for size in range(min_length, max_length + 1):

        # Record every start position of every sequence of this size
        positions = {}

        for position in range(len(letters) - size + 1):
            sequence = letters[position:position + size]
            if sequence not in positions:
                positions[sequence] = []
            positions[sequence].append(position)

        for sequence, indexes in positions.items():
            if len(indexes) >= 2:
                repeated[sequence] = indexes

    return repeated


def calculate_distances(repeated):
    """For each sequence, the gaps between one repeat and the next."""

    distances = {}

    for sequence, positions in repeated.items():

        sequence_distances = []

        for index in range(len(positions) - 1):
            sequence_distances.append(positions[index + 1] - positions[index])

        distances[sequence] = sequence_distances

    return distances


def find_factors(number, max_factor=20):
    """All factors of number from 2 up to max_factor."""

    factors = []

    for factor in range(2, min(number, max_factor) + 1):
        if number % factor == 0:
            factors.append(factor)

    return factors


def check_kasiski_settings(max_key_length, min_sequence_length, max_sequence_length):
    """Raise ValueError if the settings make no sense."""

    if not isinstance(max_key_length, int) or max_key_length < 2:
        raise ValueError("Maximum key length must be at least 2")

    if (
        not isinstance(min_sequence_length, int)
        or not isinstance(max_sequence_length, int)
        or min_sequence_length < 2
        or max_sequence_length < min_sequence_length
    ):
        raise ValueError("Invalid sequence length range")


def count_factor_votes(distances, max_key_length):
    """Every factor of every distance gets one vote. Returns {factor: votes}."""

    votes = {}

    for sequence_distances in distances.values():
        for distance in sequence_distances:
            for factor in find_factors(distance, max_key_length):
                if factor not in votes:
                    votes[factor] = 0
                votes[factor] += 1

    return votes


def kasiski_examination(
    ciphertext,
    max_key_length=20,
    min_sequence_length=3,
    max_sequence_length=5
):
    """Guess Vigenere key lengths from repeated sequences. Most votes first."""

    check_kasiski_settings(max_key_length, min_sequence_length, max_sequence_length)

    repeated = find_repeated_sequences(
        ciphertext,
        min_sequence_length,
        max_sequence_length
    )
    distances = calculate_distances(repeated)
    votes = count_factor_votes(distances, max_key_length)

    results = []

    for key_length, score in votes.items():
        results.append({"key_length": key_length, "score": score})

    results.sort(key=lambda item: item["score"], reverse=True)

    return results
