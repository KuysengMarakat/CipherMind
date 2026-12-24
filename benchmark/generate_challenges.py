"""
Generate labelled CTF-style challenges for the CipherMind benchmark.

Each challenge is a dict:
    {"id", "source", "category", "cipher", "layers", "ciphertext", "expected"}

"expected" is the exact plaintext (or flag) the solver should recover.
"source" says where the challenge comes from; here it is always "generated".
Generation is seeded, so the benchmark is reproducible.
"""

import base64
import os
import random
import sys
from collections import Counter

# Allow running this file directly from the benchmark/ folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from classical.vigenere import vigenere_encrypt
from classical.substitution import substitution_encrypt
from classical.xor import xor_encrypt

# Short flags (for encodings and Caesar-family ciphers).
FLAGS = [
    "CTF{base_and_shift}",
    "CTF{l4y3r5_0f_c0d3}",
    "CTF{try_h4rd3r}",
    "CTF{crypto_is_fun}",
    "CTF{keep_going_now}",
    "CTF{anoth3r_on3}",
]

# Longer English texts (for Vigenere / substitution / XOR, which need
# enough letters for statistical analysis).
SENTENCES = [
    "cryptography is the practice and study of techniques for secure "
    "communication in the presence of adversaries who want to read private data",
    "the quick brown fox jumps over the lazy dog while the secret message "
    "hides inside a longer english sentence that gives the attack enough letters",
    "security researchers use frequency analysis and pattern matching to break "
    "classical ciphers that were once believed to be completely unbreakable by hand",
]

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# The keys the generator picks from at random.
AFFINE_A_VALUES = [3, 5, 7, 11, 17, 19, 21, 23, 25]
VIGENERE_KEYS = ["LEMON", "CRYPTO", "SECRET", "CIPHER"]
XOR_KEYS = [b"key", b"abc", b"pass"]


# ---- classical ciphers (text in, text out) ---------------------------------

def caesar_encrypt(text, shift):
    """Move every letter forward by shift places. Other characters stay."""
    result = ""
    for char in text:
        if "a" <= char <= "z":
            result += chr((ord(char) - ord("a") + shift) % 26 + ord("a"))
        elif "A" <= char <= "Z":
            result += chr((ord(char) - ord("A") + shift) % 26 + ord("A"))
        else:
            result += char
    return result


def atbash_encrypt(text):
    """Swap A<->Z, B<->Y, and so on. Other characters stay."""
    result = ""
    for char in text:
        if "a" <= char <= "z":
            result += chr(ord("z") - (ord(char) - ord("a")))
        elif "A" <= char <= "Z":
            result += chr(ord("Z") - (ord(char) - ord("A")))
        else:
            result += char
    return result


def affine_encrypt(text, a, b):
    """Replace each letter x (0-25) with (a * x + b) mod 26. Other characters stay."""
    result = ""
    for char in text:
        if "a" <= char <= "z":
            result += chr((a * (ord(char) - ord("a")) + b) % 26 + ord("a"))
        elif "A" <= char <= "Z":
            result += chr((a * (ord(char) - ord("A")) + b) % 26 + ord("A"))
        else:
            result += char
    return result


def random_substitution_key(rng):
    """Return the alphabet in a random order, used as a substitution key."""
    letters = list(ALPHABET)
    rng.shuffle(letters)
    return "".join(letters)


# ---- encodings (text in, encoded text out) ---------------------------------

def to_base64(text):
    """Encode as Base64, for example "Hi" -> "SGk="."""
    return base64.b64encode(text.encode()).decode()


def to_base32(text):
    """Encode as Base32, for example "Hi" -> "JBUQ===="."""
    return base64.b32encode(text.encode()).decode()


def to_base85(text):
    """Encode as Base85."""
    return base64.b85encode(text.encode()).decode()


def to_hex(text):
    """Encode as hex, for example "Hi" -> "4869"."""
    return text.encode().hex()


def to_binary(text):
    """Write each byte as 8 bits, for example "Hi" -> "01001000 01101001"."""
    return " ".join(f"{byte:08b}" for byte in text.encode())


def to_octal(text):
    """Write each byte in octal, for example "Hi" -> "110 151"."""
    return " ".join(f"{byte:o}" for byte in text.encode())


def to_decimal(text):
    """Write each byte as a number, for example "Hi" -> "72 105"."""
    return " ".join(str(byte) for byte in text.encode())


def to_url(text):
    """URL-encode every byte, for example "Hi" -> "%48%69"."""
    return "".join(f"%{byte:02X}" for byte in text.encode())


# Single encodings, in the order their challenges are made.
ENCODINGS = {
    "base64": to_base64,
    "base32": to_base32,
    "base85": to_base85,
    "hex": to_hex,
    "binary": to_binary,
    "octal": to_octal,
    "decimal": to_decimal,
    "url": to_url,
}

# Encodings a multi-layer challenge can stack on top of each other.
LAYER_OPTIONS = [
    ("hex", to_hex),
    ("base64", to_base64),
    ("base32", to_base32),
]


# ---- challenge sections -----------------------------------------------------

def add_challenge(challenges, category, cipher, layers, ciphertext, expected):
    """Append one challenge. IDs count up in order: G01, G02, ..."""
    challenges.append({
        "id": f"G{len(challenges) + 1:02d}",
        "source": "generated",
        "category": category,
        "cipher": cipher,
        "layers": layers,
        "ciphertext": ciphertext,
        "expected": expected,
    })


def add_encoding_challenges(challenges):
    """1. Every single encoding on the first four flags."""
    for name, encode in ENCODINGS.items():
        for flag in FLAGS[:4]:
            add_challenge(challenges, "encoding", name, 1, encode(flag), flag)


def add_short_cipher_challenges(challenges, rng):
    """2. Caesar, Atbash and Affine, which work on short flags."""
    for flag in FLAGS[:4]:
        shift = rng.randint(1, 25)
        add_challenge(challenges, "classical", "caesar", 1,
                      caesar_encrypt(flag, shift), flag)

        add_challenge(challenges, "classical", "atbash", 1,
                      atbash_encrypt(flag), flag)

        key_a = rng.choice(AFFINE_A_VALUES)
        key_b = rng.randint(1, 25)
        add_challenge(challenges, "classical", "affine", 1,
                      affine_encrypt(flag, key_a, key_b), flag)


def add_long_cipher_challenges(challenges, rng):
    """3. Vigenere, substitution and XOR, which need long English text."""
    for sentence in SENTENCES:
        key = rng.choice(VIGENERE_KEYS)
        add_challenge(challenges, "classical", "vigenere", 1,
                      vigenere_encrypt(sentence, key), sentence)

        sub_key = random_substitution_key(rng)
        add_challenge(challenges, "classical", "substitution", 1,
                      substitution_encrypt(sentence, sub_key), sentence)

        xor_key = rng.choice(XOR_KEYS)
        xor_hex = xor_encrypt(sentence.encode(), xor_key).hex()
        add_challenge(challenges, "classical", "xor", 1, xor_hex, sentence)


def add_multi_layer_challenges(challenges, rng):
    """4. A flag through 2 or 3 layers: sometimes a Caesar shift, then encodings.

    The cipher name lists the layers in the order they were added.
    """
    for _ in range(12):
        flag = rng.choice(FLAGS)
        depth = rng.choice([2, 3])
        text = flag
        names = []

        # The innermost layer is a Caesar shift half of the time.
        if rng.random() < 0.5:
            shift = rng.randint(1, 25)
            text = caesar_encrypt(text, shift)
            names.append("caesar")

        # Add random encodings until there are depth layers.
        while len(names) < depth:
            name, encode = rng.choice(LAYER_OPTIONS)
            text = encode(text)
            names.append(name)

        add_challenge(challenges, "multi_layer", " -> ".join(names),
                      len(names), text, flag)


def generate(seed=2026):
    """Return a list of labelled challenges. The same seed gives the same list."""
    rng = random.Random(seed)
    challenges = []

    # The order matters: every section takes its random numbers from
    # the same rng, so changing the order would change the challenges.
    add_encoding_challenges(challenges)
    add_short_cipher_challenges(challenges, rng)
    add_long_cipher_challenges(challenges, rng)
    add_multi_layer_challenges(challenges, rng)

    return challenges


if __name__ == "__main__":
    items = generate()
    print(f"Generated {len(items)} challenges")
    for category, count in Counter(item["category"] for item in items).items():
        print(f"  {category}: {count}")
