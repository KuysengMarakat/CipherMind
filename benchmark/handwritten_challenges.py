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
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark.generate_challenges import (
    affine_encrypt, atbash_encrypt, caesar_encrypt,
    to_base32, to_base64, to_base85, to_binary, to_decimal, to_hex, to_url,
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

# The decoder's table turned around: letter -> Morse code.
TEXT_TO_MORSE = {letter: code for code, letter in MORSE_TO_TEXT.items()}


# ---- small encoders (text in, text out) ----------------------------------

def base58(text):
    """Encode as Base58: the bytes are one big number written in base 58."""
    data = text.encode()
    number = int.from_bytes(data, "big")
    result = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        result = BASE58_ALPHABET[remainder] + result
    # Each leading zero byte is written as the first alphabet character.
    zeros = len(data) - len(data.lstrip(b"\x00"))
    return BASE58_ALPHABET[0] * zeros + result


def morse(text):
    """Write text in Morse code: spaces between letters, " / " between words."""
    morse_words = []
    for word in text.upper().split():
        codes = [TEXT_TO_MORSE[char] for char in word]
        morse_words.append(" ".join(codes))
    return " / ".join(morse_words)


def html_decimal(text):
    """Write every character as a decimal HTML entity, for example "&#65;"."""
    return "".join(f"&#{ord(char)};" for char in text)


def html_hex(text):
    """Write every character as a hex HTML entity, for example "&#x41;"."""
    return "".join(f"&#x{ord(char):x};" for char in text)


def reverse(text):
    """Return the text backwards."""
    return text[::-1]


def rot13(text):
    """ROT13 is Caesar with shift 13."""
    return caesar_encrypt(text, 13)


def aes_ecb_hex(text):
    """Real AES-128 output. The key is not given, so this must stay unsolved."""
    # Imported here because only this function needs the cryptography package.
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    data = text.encode()
    # AES works on 16-byte blocks, so pad with spaces to a full block.
    data += b" " * (-len(data) % 16)
    encryptor = Cipher(algorithms.AES(b"benchmark key 16"), modes.ECB()).encryptor()
    return (encryptor.update(data) + encryptor.finalize()).hex()


# ---- challenge sections ---------------------------------------------------

def add_challenge(challenges, category, cipher, layers, ciphertext, expected):
    """Append one challenge. IDs count up in order: H01, H02, ..."""
    challenges.append({
        "id": f"H{len(challenges) + 1:02d}",
        "source": "handwritten",
        "category": category,
        "cipher": cipher,
        "layers": layers,
        "ciphertext": ciphertext,
        "expected": expected,
    })


def add_new_encodings(challenges):
    """1. Encodings the generator does not use."""
    flag1, flag2, flag3 = FLAGS
    text1, text2, text3 = SENTENCES

    for flag in FLAGS:
        add_challenge(challenges, "encoding", "base58", 1, base58(flag), flag)
    for message in ("MEET AT DAWN", "SEND HELP NOW", "THE KEY IS UNDER THE MAT"):
        add_challenge(challenges, "encoding", "morse", 1, morse(message), message)

    add_challenge(challenges, "encoding", "html_entities", 1, html_decimal(flag1), flag1)
    add_challenge(challenges, "encoding", "html_entities", 1, html_hex(flag2), flag2)
    add_challenge(challenges, "encoding", "reverse", 1, reverse(flag3), flag3)
    add_challenge(challenges, "encoding", "reverse", 1, reverse(text1), text1)

    zlib_base64 = base64.b64encode(zlib.compress(text2.encode())).decode()
    add_challenge(challenges, "encoding", "zlib + base64", 1, zlib_base64, text2)

    # mtime=0 keeps the gzip header the same on every run.
    gzip_hex = gzip.compress(text3.encode(), mtime=0).hex()
    add_challenge(challenges, "encoding", "gzip + hex", 1, gzip_hex, text3)


def add_classical_ciphers(challenges):
    """2. Classical ciphers with new messages and keys."""
    flag1 = FLAGS[0]
    text1, text2, text3 = SENTENCES

    add_challenge(challenges, "classical", "rot13", 1, rot13(text1), text1)
    add_challenge(challenges, "classical", "caesar", 1, caesar_encrypt(text2, 7), text2)
    add_challenge(challenges, "classical", "atbash", 1, atbash_encrypt(text3), text3)
    add_challenge(challenges, "classical", "affine", 1, affine_encrypt(text1, 5, 8), text1)
    add_challenge(challenges, "classical", "vigenere", 1,
                  vigenere_encrypt(text2, "ORANGE"), text2)
    add_challenge(challenges, "classical", "vigenere", 1,
                  vigenere_encrypt(text3, "KEYBOARD"), text3)
    add_challenge(challenges, "classical", "substitution", 1,
                  substitution_encrypt(text1, "QWERTYUIOPASDFGHJKLZXCVBNM"), text1)
    add_challenge(challenges, "classical", "xor (1-byte key)", 1,
                  xor_encrypt(text2.encode(), b"\x5a").hex(), text2)
    add_challenge(challenges, "classical", "xor (repeating key)", 1,
                  xor_encrypt(text3.encode(), b"secret").hex(), text3)
    add_challenge(challenges, "classical", "xor (flag, short key)", 1,
                  xor_encrypt(flag1.encode(), b"k3y").hex(), flag1)


def add_multi_layer_chains(challenges):
    """3. Fixed multi-layer chains.

    The name lists the layers in the order the solver has to remove them.
    """
    flag1, flag2, flag3 = FLAGS

    add_challenge(challenges, "multi_layer", "base64 -> base64 -> base64", 3,
                  to_base64(to_base64(to_base64(flag1))), flag1)
    add_challenge(challenges, "multi_layer", "hex -> base32 -> rot13", 3,
                  to_hex(to_base32(rot13(flag2))), flag2)
    add_challenge(challenges, "multi_layer", "binary -> base64", 2,
                  to_binary(to_base64(flag3)), flag3)
    add_challenge(challenges, "multi_layer", "url -> hex", 2,
                  to_url(to_hex(flag1)), flag1)
    add_challenge(challenges, "multi_layer", "reverse -> base64", 2,
                  reverse(to_base64(flag2)), flag2)
    add_challenge(challenges, "multi_layer", "base85 -> hex", 2,
                  to_base85(to_hex(flag3)), flag3)
    add_challenge(challenges, "multi_layer", "hex -> base64 -> atbash", 3,
                  to_hex(to_base64(atbash_encrypt(flag1))), flag1)
    add_challenge(challenges, "multi_layer", "base58 -> base64", 2,
                  base58(to_base64(flag2)), flag2)
    add_challenge(challenges, "multi_layer", "decimal -> base64", 2,
                  to_decimal(to_base64(flag3)), flag3)
    add_challenge(challenges, "multi_layer", "hex -> base32 -> base64 -> caesar", 4,
                  to_hex(to_base32(to_base64(caesar_encrypt(flag1, 9)))), flag1)

    # A cipher between two encodings. The middle text looks like an
    # encoding, so the search must also try Caesar, Atbash, Affine and
    # reversal there
    # (see CandidateGenerator.hidden_layer_candidates).
    add_challenge(challenges, "multi_layer", "base64 -> caesar -> base64", 3,
                  to_base64(caesar_encrypt(to_base64(flag2), 5)), flag2)
    add_challenge(challenges, "multi_layer", "hex -> atbash -> base32", 3,
                  to_hex(atbash_encrypt(to_base32(flag3))), flag3)


def add_unbreakable(challenges):
    """4. Inputs that must NOT be solved: there is no weakness to find."""
    # Bytes that look random but follow a fixed rule, so they never change.
    random_bytes = bytes((index * 197 + 89) % 256 for index in range(48))

    add_challenge(challenges, "not_breakable", "aes-128 (key not given)", 1,
                  aes_ecb_hex(SENTENCES[0]), None)
    add_challenge(challenges, "not_breakable", "random bytes", 1,
                  random_bytes.hex(), None)


def handwritten():
    """Return the hand-written challenges (same shape as generate())."""
    challenges = []
    add_new_encodings(challenges)
    add_classical_ciphers(challenges)
    add_multi_layer_chains(challenges)
    add_unbreakable(challenges)
    return challenges


if __name__ == "__main__":
    items = handwritten()
    print(f"Hand-written challenges: {len(items)}")
    for category, count in Counter(item["category"] for item in items).items():
        print(f"  {category}: {count}")
