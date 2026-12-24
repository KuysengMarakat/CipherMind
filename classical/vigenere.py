
# ==========================================
# Vigenere Cipher
# ==========================================
# Like Caesar, but the shift changes for every letter.
# The shifts come from a keyword that repeats (LEMON -> LEMONLEMON...).


def letter_to_number(char):
    """Convert a letter to 0-25 (A or a = 0)."""

    return ord(char.upper()) - ord("A")


def number_to_letter(number, uppercase=True):
    """Convert 0-25 back to a letter, in upper or lower case."""

    letter = chr(number + ord("A"))

    if uppercase:
        return letter

    return letter.lower()


def validate_key(key):
    """Check the keyword and return it in upper case."""

    if not isinstance(key, str):
        raise TypeError("Key must be text")

    if not key or not key.isascii() or not key.isalpha():
        raise ValueError("Key must contain English letters only")

    return key.upper()


def vigenere_transform(text, key, decrypt=False):
    """Encrypt (or decrypt) text with the keyword. Non-letters stay the same."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    key = validate_key(key)

    result = []

    # Only letters use up a key letter, so we count them separately
    key_index = 0

    for char in text:

        if not (char.isascii() and char.isalpha()):
            # Spaces, digits and symbols are not encrypted
            result.append(char)
            continue

        text_number = letter_to_number(char)
        key_number = letter_to_number(key[key_index % len(key)])

        if decrypt:
            new_number = (text_number - key_number) % 26
        else:
            new_number = (text_number + key_number) % 26

        # Keep the original upper or lower case
        result.append(number_to_letter(new_number, char.isupper()))

        key_index += 1

    return "".join(result)


def vigenere_encrypt(text, key):
    """Encrypt text with a Vigenere keyword."""

    return vigenere_transform(text, key)


def vigenere_decrypt(text, key):
    """Decrypt text with a Vigenere keyword."""

    return vigenere_transform(text, key, decrypt=True)
