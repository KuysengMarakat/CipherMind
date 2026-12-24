
# ==========================================
# Simple Substitution Cipher
# ==========================================
# The key is the alphabet in a mixed order. Letter number i of the
# alphabet is replaced by letter number i of the key.

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def validate_key(key):
    """Check that the key uses each of the 26 letters once. Returns it in upper case."""

    if not isinstance(key, str):
        raise TypeError("Key must be text")

    key = key.upper()

    if len(key) != 26:
        raise ValueError("Key must contain 26 letters")

    for char in key:
        if not "A" <= char <= "Z":
            raise ValueError("Key must contain English letters only")

    if len(set(key)) != 26:
        raise ValueError("Key cannot contain duplicate letters")

    return key


def replace_letters(text, source, target):
    """Replace each letter with the letter at the same place in target.

    The letter is looked up in source. Case is kept; non-letters stay the same.
    """

    result = ""

    for char in text:

        if not (char.isascii() and char.isalpha()):
            result += char
            continue

        position = source.index(char.upper())
        new_char = target[position]

        if char.islower():
            new_char = new_char.lower()

        result += new_char

    return result


def substitution_encrypt(text, key):
    """Encrypt text: alphabet letter -> key letter."""

    key = validate_key(key)

    return replace_letters(text, ALPHABET, key)


def substitution_decrypt(text, key):
    """Decrypt text: key letter -> alphabet letter."""

    key = validate_key(key)

    return replace_letters(text, key, ALPHABET)
