
# ==========================================
# Caesar Cipher
# ==========================================
# Every letter is moved the same number of places in the alphabet.


def shift_letter_back(char, shift):
    """Move one letter back by `shift` places. Other characters stay the same."""

    if "A" <= char <= "Z":
        base = ord("A")
    elif "a" <= char <= "z":
        base = ord("a")
    else:
        # Spaces, digits and symbols are not encrypted
        return char

    position = ord(char) - base

    # "% 26" wraps around, so A moved back by 1 becomes Z
    new_position = (position - shift) % 26

    return chr(new_position + base)


def caesar_decrypt(text, shift):
    """Decrypt Caesar text by moving every letter back by `shift` places."""

    result = ""

    for char in text:
        result += shift_letter_back(char, shift)

    return result
