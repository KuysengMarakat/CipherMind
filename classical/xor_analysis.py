
# ==========================================
# XOR Scoring Helpers
# ==========================================
# Small tools used by xor_recovery.py to decrypt with one key byte and
# to measure how readable and English-like the result is.

# How often each letter A-Z appears in English text
ENGLISH_FREQUENCIES = [
    0.08167, 0.01492, 0.02782, 0.04253,
    0.12702, 0.02228, 0.02015, 0.06094,
    0.06966, 0.00153, 0.00772, 0.04025,
    0.02406, 0.06749, 0.07507, 0.01929,
    0.00095, 0.05987, 0.06327, 0.09056,
    0.02758, 0.00978, 0.02360, 0.00150,
    0.01974, 0.00074
]


def calculate_printable_ratio(data):
    """Fraction of bytes that are printable ASCII (or tab/newline)."""

    if len(data) == 0:
        return 0.0

    printable_count = 0

    for byte in data:
        if 32 <= byte <= 126 or byte in (9, 10, 13):
            printable_count += 1

    return printable_count / len(data)


def calculate_english_score(data):
    """Chi-squared distance from English letter counts (lower is better).

    Returns None if the data has no letters.
    """

    frequencies = [0] * 26
    total_letters = 0

    for byte in data:

        if 65 <= byte <= 90:
            position = byte - 65      # upper case A-Z
        elif 97 <= byte <= 122:
            position = byte - 97      # lower case a-z
        else:
            continue

        frequencies[position] += 1
        total_letters += 1

    if total_letters == 0:
        return None

    score = 0.0

    for index in range(26):
        expected = total_letters * ENGLISH_FREQUENCIES[index]
        actual = frequencies[index]
        score += ((actual - expected) ** 2) / expected

    return score


def decrypt_single_byte_xor(ciphertext, key):
    """XOR every byte with the same one-byte key (0-255)."""

    result = []

    for byte in ciphertext:
        result.append(byte ^ key)

    return bytes(result)
