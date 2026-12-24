
# ==========================================
# Atbash Cipher
# ==========================================
# The alphabet is reversed: A becomes Z, B becomes Y, and so on.
# Doing it twice gives the original text, so one function both
# encrypts and decrypts.


def atbash_transform(text):
    """Swap every letter with its mirror letter. Other characters stay the same."""

    result = ""

    for char in text:

        if "A" <= char <= "Z":
            position = ord(char) - ord("A")
            result += chr(25 - position + ord("A"))

        elif "a" <= char <= "z":
            position = ord(char) - ord("a")
            result += chr(25 - position + ord("a"))

        else:
            # Spaces, digits and symbols are not encrypted
            result += char

    return result
