
# ==========================================
# Affine Cipher
# ==========================================
# Encryption: y = (a * x + b) mod 26
# Decryption: x = a_inverse * (y - b) mod 26

# The tests also import modular_inverse from this file
from maths.number_theory import modular_inverse

ALPHABET_SIZE = 26

# Only these values of "a" have an inverse modulo 26
# (they share no factor with 26), so only they can be decrypted
VALID_A_VALUES = [
    1, 3, 5, 7, 9, 11,
    15, 17, 19, 21, 23, 25
]


def decrypt_letter(char, inverse_a, b):
    """Decrypt one letter. Other characters stay the same."""

    if "A" <= char <= "Z":
        base = ord("A")
    elif "a" <= char <= "z":
        base = ord("a")
    else:
        # Spaces, digits and symbols are not encrypted
        return char

    position = ord(char) - base
    new_position = (inverse_a * (position - b)) % ALPHABET_SIZE

    return chr(new_position + base)


def affine_decrypt(text, a, b):
    """Decrypt Affine text with the key pair (a, b)."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if a not in VALID_A_VALUES:
        raise ValueError("Invalid multiplication key")

    if not 0 <= b < ALPHABET_SIZE:
        raise ValueError("Invalid addition key")

    inverse_a = modular_inverse(a, ALPHABET_SIZE)

    result = []

    for char in text:
        result.append(decrypt_letter(char, inverse_a, b))

    return "".join(result)
