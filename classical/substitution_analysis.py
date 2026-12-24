
# ==========================================
# Substitution: First Key Guess
# ==========================================
# The most common ciphertext letter is probably E, the next one T,
# and so on. This gives a rough first key.


# English letters from most common to least common
ENGLISH_FREQUENCY_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def clean_text(text):
    """Keep only the English letters of the text, in upper case."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    letters = ""

    for char in text:
        if char.isascii() and char.isalpha():
            letters += char.upper()

    return letters


def count_letters(text):
    """Count each letter A-Z. Returns {letter: count}, every letter included."""

    letters = clean_text(text)

    frequencies = {}

    for char in ALPHABET:
        frequencies[char] = 0

    for char in letters:
        frequencies[char] += 1

    return frequencies


def estimate_substitution_key(ciphertext):
    """Guess a key by matching letter frequencies with English."""

    frequencies = count_letters(ciphertext)

    if sum(frequencies.values()) == 0:
        raise ValueError("Input contains no English letters")

    # Cipher letters from most common to least common
    cipher_order = sorted(
        ALPHABET,
        key=lambda char: frequencies[char],
        reverse=True
    )

    # The key says which cipher letter replaces each plain letter A-Z
    key = [""] * 26

    for index in range(26):
        plain_letter = ENGLISH_FREQUENCY_ORDER[index]
        position = ord(plain_letter) - ord("A")
        key[position] = cipher_order[index]

    return "".join(key)
