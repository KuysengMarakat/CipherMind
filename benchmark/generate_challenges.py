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


def caesar_encrypt(text, shift):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr((ord(ch) - 97 + shift) % 26 + 97)
        elif "A" <= ch <= "Z":
            out += chr((ord(ch) - 65 + shift) % 26 + 65)
        else:
            out += ch
    return out


def atbash_encrypt(text):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr(122 - (ord(ch) - 97))
        elif "A" <= ch <= "Z":
            out += chr(90 - (ord(ch) - 65))
        else:
            out += ch
    return out


def affine_encrypt(text, a, b):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr((a * (ord(ch) - 97) + b) % 26 + 97)
        elif "A" <= ch <= "Z":
            out += chr((a * (ord(ch) - 65) + b) % 26 + 65)
        else:
            out += ch
    return out


# Encoding functions: text -> encoded string.
ENCODINGS = {
    "base64": lambda s: base64.b64encode(s.encode()).decode(),
    "base32": lambda s: base64.b32encode(s.encode()).decode(),
    "base85": lambda s: base64.b85encode(s.encode()).decode(),
    "hex": lambda s: s.encode().hex(),
    "binary": lambda s: " ".join(f"{b:08b}" for b in s.encode()),
    "octal": lambda s: " ".join(f"{b:o}" for b in s.encode()),
    "decimal": lambda s: " ".join(str(b) for b in s.encode()),
    "url": lambda s: "".join(f"%{b:02X}" for b in s.encode()),
}


def random_substitution_key(rng):
    letters = list(ALPHABET)
    rng.shuffle(letters)
    return "".join(letters)


def generate(seed=2026):
    """Return a list of labelled challenges."""
    rng = random.Random(seed)
    challenges = []
    next_id = [0]

    def add(category, cipher, layers, ciphertext, expected):
        next_id[0] += 1
        challenges.append({
            "id": f"G{next_id[0]:02d}",
            "source": "generated",
            "category": category,
            "cipher": cipher,
            "layers": layers,
            "ciphertext": ciphertext,
            "expected": expected,
        })

    # 1. Single encodings (each encoding on several flags).
    for name, encode in ENCODINGS.items():
        for flag in FLAGS[:4]:
            add("encoding", name, 1, encode(flag), flag)

    # 2. Classical ciphers that work on short flags.
    for flag in FLAGS[:4]:
        shift = rng.randint(1, 25)
        add("classical", "caesar", 1, caesar_encrypt(flag, shift), flag)
        add("classical", "atbash", 1, atbash_encrypt(flag), flag)
        a = rng.choice([3, 5, 7, 11, 17, 19, 21, 23, 25])
        b = rng.randint(1, 25)
        add("classical", "affine", 1, affine_encrypt(flag, a, b), flag)

    # 3. Classical ciphers that need long text.
    for sentence in SENTENCES:
        key = rng.choice(["LEMON", "CRYPTO", "SECRET", "CIPHER"])
        add("classical", "vigenere", 1, vigenere_encrypt(sentence, key), sentence)
        sub_key = random_substitution_key(rng)
        add("classical", "substitution", 1,
            substitution_encrypt(sentence, sub_key), sentence)
        xor_key = rng.choice([b"key", b"abc", b"pass"])
        add("classical", "xor", 1, xor_encrypt(sentence.encode(), xor_key).hex(),
            sentence)

    # 4. Multi-layer: a flag through 2 or 3 encoding/Caesar layers.
    layer_options = [
        ("hex", lambda s: s.encode().hex()),
        ("base64", lambda s: base64.b64encode(s.encode()).decode()),
        ("base32", lambda s: base64.b32encode(s.encode()).decode()),
        ("caesar", None),  # handled specially
    ]
    for _ in range(12):
        flag = rng.choice(FLAGS)
        depth = rng.choice([2, 3])
        text = flag
        names = []
        # Innermost first: optionally a Caesar shift, then encodings.
        if rng.random() < 0.5:
            shift = rng.randint(1, 25)
            text = caesar_encrypt(text, shift)
            names.append("caesar")
        for _ in range(depth - len(names)):
            name, fn = rng.choice(layer_options[:3])
            text = fn(text)
            names.append(name)
        add("multi_layer", " -> ".join(names), len(names), text, flag)

    return challenges


if __name__ == "__main__":
    items = generate()
    print(f"Generated {len(items)} challenges")
    from collections import Counter
    for cat, count in Counter(c["category"] for c in items).items():
        print(f"  {cat}: {count}")
