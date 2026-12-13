"""
Hand-written challenges for the CipherMind benchmark.

The generated set (generate_challenges.py) only uses the transformations
its own random generator knows about. This second set was written by hand
by the project team, in the style of beginner CTF crypto challenges, to
cover what the generator leaves out:

  - encodings the generator does not use (Base58, Morse, HTML entities,
    reversed text, compressed data)
  - new messages and keys for the classical ciphers
  - fixed multi-layer chains, including some we expected to be hard
  - inputs that must NOT be solved (real AES output, random bytes)

Every challenge here is our own. None is copied from a CTF platform.
Nothing is random, so the set is the same on every run.
"""

import base64
import gzip
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark.generate_challenges import (
    affine_encrypt, atbash_encrypt, caesar_encrypt,
)
from classical.substitution import substitution_encrypt
from classical.vigenere import vigenere_encrypt
from classical.xor import xor_encrypt
from decoders.extra_decoders import MORSE_TO_TEXT

FLAGS = [
    "CTF{h4nd_wr1tt3n_0n3}",
    "CTF{second_test_flag}",
    "CTF{n0t_fr0m_th3_g3n3r4t0r}",
]

SENTENCES = [
    "the students met in the library every evening to practise breaking old "
    "ciphers and they wrote down every step so that others could learn from it",
    "a good password is long and hard to guess but a good cipher must stay "
    "secure even when the attacker knows exactly how the whole system works",
    "when the message arrived nobody could read it until someone noticed that "
    "the most common letter in the text was probably standing in for the letter e",
]

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
TEXT_TO_MORSE = {letter: code for code, letter in MORSE_TO_TEXT.items()}


# ---- small encoders (text in, text out) ----------------------------------

def b64(text):
    return base64.b64encode(text.encode()).decode()


def b32(text):
    return base64.b32encode(text.encode()).decode()


def b85(text):
    return base64.b85encode(text.encode()).decode()


def to_hex(text):
    return text.encode().hex()


def to_binary(text):
    return " ".join(f"{byte:08b}" for byte in text.encode())


def to_decimal(text):
    return " ".join(str(byte) for byte in text.encode())


def to_url(text):
    return "".join(f"%{byte:02X}" for byte in text.encode())


def base58(text):
    data = text.encode()
    number = int.from_bytes(data, "big")
    out = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        out = BASE58_ALPHABET[remainder] + out
    # Each leading zero byte is written as the first alphabet character.
    zeros = len(data) - len(data.lstrip(b"\x00"))
    return BASE58_ALPHABET[0] * zeros + out


def morse(text):
    words = text.upper().split()
    return " / ".join(" ".join(TEXT_TO_MORSE[ch] for ch in word) for word in words)


def html_decimal(text):
    return "".join(f"&#{ord(ch)};" for ch in text)


def html_hex(text):
    return "".join(f"&#x{ord(ch):x};" for ch in text)


def reverse(text):
    return text[::-1]


def rot13(text):
    return caesar_encrypt(text, 13)


def aes_ecb_hex(text):
    """Real AES-128 output. The key is not given, so this must stay unsolved."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    data = text.encode()
    data += b" " * (-len(data) % 16)
    encryptor = Cipher(algorithms.AES(b"benchmark key 16"), modes.ECB()).encryptor()
    return (encryptor.update(data) + encryptor.finalize()).hex()


def handwritten():
    """Return the hand-written challenges (same shape as generate())."""
    challenges = []

    def add(category, cipher, layers, ciphertext, expected):
        challenges.append({
            "id": f"H{len(challenges) + 1:02d}",
            "source": "handwritten",
            "category": category,
            "cipher": cipher,
            "layers": layers,
            "ciphertext": ciphertext,
            "expected": expected,
        })

    f1, f2, f3 = FLAGS
    s1, s2, s3 = SENTENCES

    # 1. Encodings the generator does not use.
    for flag in FLAGS:
        add("encoding", "base58", 1, base58(flag), flag)
    for message in ("MEET AT DAWN", "SEND HELP NOW", "THE KEY IS UNDER THE MAT"):
        add("encoding", "morse", 1, morse(message), message)
    add("encoding", "html_entities", 1, html_decimal(f1), f1)
    add("encoding", "html_entities", 1, html_hex(f2), f2)
    add("encoding", "reverse", 1, reverse(f3), f3)
    add("encoding", "reverse", 1, reverse(s1), s1)
    add("encoding", "zlib + base64", 1,
        base64.b64encode(zlib.compress(s2.encode())).decode(), s2)
    add("encoding", "gzip + hex", 1,
        gzip.compress(s3.encode(), mtime=0).hex(), s3)

    # 2. Classical ciphers with new messages and keys.
    add("classical", "rot13", 1, rot13(s1), s1)
    add("classical", "caesar", 1, caesar_encrypt(s2, 7), s2)
    add("classical", "atbash", 1, atbash_encrypt(s3), s3)
    add("classical", "affine", 1, affine_encrypt(s1, 5, 8), s1)
    add("classical", "vigenere", 1, vigenere_encrypt(s2, "ORANGE"), s2)
    add("classical", "vigenere", 1, vigenere_encrypt(s3, "KEYBOARD"), s3)
    add("classical", "substitution", 1,
        substitution_encrypt(s1, "QWERTYUIOPASDFGHJKLZXCVBNM"), s1)
    add("classical", "xor (1-byte key)", 1, xor_encrypt(s2.encode(), b"\x5a").hex(), s2)
    add("classical", "xor (repeating key)", 1,
        xor_encrypt(s3.encode(), b"secret").hex(), s3)
    add("classical", "xor (flag, short key)", 1,
        xor_encrypt(f1.encode(), b"k3y").hex(), f1)

    # 3. Fixed multi-layer chains. The name lists the layers in the order
    #    the solver has to remove them.
    add("multi_layer", "base64 -> base64 -> base64", 3, b64(b64(b64(f1))), f1)
    add("multi_layer", "hex -> base32 -> rot13", 3, to_hex(b32(rot13(f2))), f2)
    add("multi_layer", "binary -> base64", 2, to_binary(b64(f3)), f3)
    add("multi_layer", "url -> hex", 2, to_url(to_hex(f1)), f1)
    add("multi_layer", "reverse -> base64", 2, reverse(b64(f2)), f2)
    add("multi_layer", "base85 -> hex", 2, b85(to_hex(f3)), f3)
    add("multi_layer", "hex -> base64 -> atbash", 3, to_hex(b64(atbash_encrypt(f1))), f1)
    add("multi_layer", "base58 -> base64", 2, base58(b64(f2)), f2)
    add("multi_layer", "decimal -> base64", 2, to_decimal(b64(f3)), f3)
    add("multi_layer", "hex -> base32 -> base64 -> caesar", 4,
        to_hex(b32(b64(caesar_encrypt(f1, 9)))), f1)
    # A cipher in the middle of two encodings. These used to fail: the middle
    # text looks like an encoding, so only its decoder was tried. The search
    # now also tries keyless ciphers there (CandidateGenerator.hidden_layer_candidates).
    add("multi_layer", "base64 -> caesar -> base64", 3,
        b64(caesar_encrypt(b64(f2), 5)), f2)
    add("multi_layer", "hex -> atbash -> base32", 3,
        to_hex(atbash_encrypt(b32(f3))), f3)

    # 4. Must NOT be solved: there is no weakness to find.
    add("not_breakable", "aes-128 (key not given)", 1, aes_ecb_hex(s1), None)
    add("not_breakable", "random bytes", 1,
        bytes((index * 197 + 89) % 256 for index in range(48)).hex(), None)

    return challenges


if __name__ == "__main__":
    from collections import Counter

    items = handwritten()
    print(f"Hand-written challenges: {len(items)}")
    for category, count in Counter(item["category"] for item in items).items():
        print(f"  {category}: {count}")
