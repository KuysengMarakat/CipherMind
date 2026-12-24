
# ==========================================
# Vigenere Key Length: Index of Coincidence
# ==========================================
# Index of coincidence (IoC): English text repeats letters more than
# random text. English scores about 0.066, random letters about 0.038.


def get_letters(text):
    """Keep only the English letters of the text, in upper case."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    letters = ""

    for char in text:
        if char.isascii() and char.isalpha():
            letters += char.upper()

    return letters


def calculate_ioc(text):
    """Chance that two letters picked at random from the text are the same."""

    letters = get_letters(text)
    total = len(letters)

    # We need at least two letters to pick a pair
    if total < 2:
        return 0.0

    # Count how many times each letter appears
    frequencies = {}

    for char in letters:
        if char not in frequencies:
            frequencies[char] = 0
        frequencies[char] += 1

    # IoC = sum of n * (n - 1) for each letter, divided by N * (N - 1)
    numerator = 0

    for frequency in frequencies.values():
        numerator += frequency * (frequency - 1)

    denominator = total * (total - 1)

    return numerator / denominator


def average_ioc_for_key_length(ciphertext, key_length):
    """Split the text into columns (one per key letter) and average their IoC.

    With the right key length, each column is a simple Caesar text,
    so its IoC looks like English.
    """

    if key_length < 1:
        raise ValueError("Key length must be positive")

    letters = get_letters(ciphertext)

    scores = []

    for position in range(key_length):

        # Every key_length-th letter was shifted by the same key letter
        column = letters[position::key_length]

        if len(column) >= 2:
            scores.append(calculate_ioc(column))

    if not scores:
        return 0.0

    return sum(scores) / len(scores)


def estimate_key_lengths(ciphertext, max_key_length=12):
    """Score every key length from 1 to max_key_length. Best (highest IoC) first."""

    if not isinstance(max_key_length, int) or max_key_length < 1:
        raise ValueError("Maximum key length must be a positive integer")

    letters = get_letters(ciphertext)

    if len(letters) < 4:
        return []

    # Each column needs at least two letters
    max_key_length = min(max_key_length, len(letters) // 2)

    results = []

    for key_length in range(1, max_key_length + 1):
        results.append({
            "key_length": key_length,
            "ioc": average_ioc_for_key_length(letters, key_length)
        })

    results.sort(key=lambda item: item["ioc"], reverse=True)

    return results
