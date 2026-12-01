"""
Every algorithm, through the same path as the web page.

Each encoding and cipher is tested on three inputs: one short word, a flag
and a sentence. This guards against bugs that only appear on short input
(for example hex "48656c6c6f" = "Hello" once showed "Not solved").
"""

import base64
import gzip
import unittest
import zlib

from backend.simple_api import solve_for_people
from classical.substitution import substitution_encrypt
from classical.vigenere import vigenere_encrypt
from classical.xor import xor_encrypt

WORD = "Hello"
FLAG = "CTF{every_algorithm_works}"
SENTENCE = "the secret meeting is at dawn near the old bridge by the river"
LONG = (
    "cryptography is the practice and study of techniques for secure "
    "communication in the presence of adversaries"
)

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def caesar(text, shift):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr((ord(ch) - 97 + shift) % 26 + 97)
        elif "A" <= ch <= "Z":
            out += chr((ord(ch) - 65 + shift) % 26 + 65)
        else:
            out += ch
    return out


def atbash(text):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr(122 - (ord(ch) - 97))
        elif "A" <= ch <= "Z":
            out += chr(90 - (ord(ch) - 65))
        else:
            out += ch
    return out


def affine(text, a, b):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr((a * (ord(ch) - 97) + b) % 26 + 97)
        elif "A" <= ch <= "Z":
            out += chr((a * (ord(ch) - 65) + b) % 26 + 65)
        else:
            out += ch
    return out


def base58(text):
    number = int.from_bytes(text.encode(), "big")
    out = ""
    while number:
        number, remainder = divmod(number, 58)
        out = BASE58[remainder] + out
    return out


ALGORITHMS = {
    "Base64": lambda s: base64.b64encode(s.encode()).decode(),
    "Base32": lambda s: base64.b32encode(s.encode()).decode(),
    "Base58": base58,
    "Base85": lambda s: base64.b85encode(s.encode()).decode(),
    "Hex": lambda s: s.encode().hex(),
    "Binary": lambda s: " ".join(f"{b:08b}" for b in s.encode()),
    "Octal": lambda s: " ".join(f"{b:o}" for b in s.encode()),
    "Decimal": lambda s: " ".join(str(b) for b in s.encode()),
    "URL": lambda s: "".join(f"%{b:02X}" for b in s.encode()),
    "HTML entities": lambda s: "".join(f"&#{b};" for b in s.encode()),
    "Reverse": lambda s: s[::-1],
    "gzip + Base64": lambda s: base64.b64encode(gzip.compress(s.encode())).decode(),
    "zlib + Hex": lambda s: zlib.compress(s.encode()).hex(),
    "Caesar 7": lambda s: caesar(s, 7),
    "ROT13": lambda s: caesar(s, 13),
    "Atbash": atbash,
    "Affine 5,8": lambda s: affine(s, 5, 8),
    "XOR key 'key'": lambda s: xor_encrypt(s.encode(), b"key").hex(),
}

# Known, documented limit: 5 bytes XOR-ed with an unknown 3-byte key are
# too few to tell the right key from the many wrong ones that also give
# letters. Every other combination must be solved.
KNOWN_LIMITS = {("XOR key 'key'", WORD)}


class EveryAlgorithmTests(unittest.TestCase):
    def test_word_flag_and_sentence(self):
        for name, encode in ALGORITHMS.items():
            for plain in (WORD, FLAG, SENTENCE):
                if (name, plain) in KNOWN_LIMITS:
                    continue
                with self.subTest(algorithm=name, plaintext=plain):
                    result = solve_for_people(encode(plain))
                    self.assertEqual((result["answer"] or "").strip(), plain)
                    expected = "verified" if plain == FLAG else "partial"
                    self.assertEqual(result["status"], expected)

    def test_long_text_ciphers(self):
        cases = {
            "Vigenere": vigenere_encrypt(LONG, "SECRET"),
            "Substitution": substitution_encrypt(LONG, "QWERTYUIOPASDFGHJKLZXCVBNM"),
        }
        for name, ciphertext in cases.items():
            with self.subTest(algorithm=name):
                self.assertEqual(solve_for_people(ciphertext)["answer"], LONG)

    def test_xor_sentences_with_different_keys(self):
        for key in (b"\x42", b"key", b"abc", b"pass", b"lemon", b"cyber"):
            with self.subTest(key=key):
                result = solve_for_people(xor_encrypt(LONG.encode(), key).hex())
                self.assertEqual(result["answer"], LONG)

    def test_plain_input_is_left_alone(self):
        for text in ("dog", "hello there", "the meeting is at dawn near the old bridge"):
            with self.subTest(text=text):
                result = solve_for_people(text)
                self.assertEqual(result["status"], "unsolved")
                self.assertIn("plain English", result["note"])


if __name__ == "__main__":
    unittest.main()
