"""The search must handle layers in any order, not one fixed chain."""

import base64
import unittest

from core.search import run_search

FLAG = "CTF{any_order_works}"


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


def affine(text, a=5, b=8):
    out = ""
    for ch in text:
        if "a" <= ch <= "z":
            out += chr((a * (ord(ch) - 97) + b) % 26 + 97)
        elif "A" <= ch <= "Z":
            out += chr((a * (ord(ch) - 65) + b) % 26 + 65)
        else:
            out += ch
    return out


LAYERS = {
    "hex": lambda s: s.encode().hex(),
    "b64": lambda s: base64.b64encode(s.encode()).decode(),
    "b32": lambda s: base64.b32encode(s.encode()).decode(),
    "rot13": lambda s: caesar(s, 13),
    "caesar5": lambda s: caesar(s, 5),
    "atbash": atbash,
    "affine": affine,
    "reverse": lambda s: s[::-1],
}


def build(chain):
    """Apply layers from first (innermost) to last (outermost)."""
    text = FLAG
    for name in chain:
        text = LAYERS[name](text)
    return text


def solved(chain):
    report = run_search(
        build(chain),
        max_depth=4,
        max_states=2000,
        time_budget=10,
        flag_pattern=r"CTF\{[^}]+\}",
    )
    return any(item.text == FLAG for item in report["results"])


class AnyOrderTests(unittest.TestCase):
    def test_many_orders(self):
        chains = [
            ["b64", "hex"],
            ["hex", "b32"],
            ["rot13", "b64"],
            ["caesar5", "hex", "b64"],
            ["atbash", "b64"],
            ["b64", "b64"],
            ["rot13", "hex", "b32"],
            ["b32", "hex"],
            ["atbash", "hex", "b64"],
            ["reverse", "hex"],
            ["b64", "reverse"],
        ]
        for chain in chains:
            with self.subTest(chain=" -> ".join(chain)):
                self.assertTrue(solved(chain))

    def test_cipher_between_encodings(self):
        # ROT13 of Base64 still looks like Base64, so decoding it directly
        # gives junk. The search must try Reverse / Atbash / Caesar /
        # Affine first.
        chains = [
            ["b64", "rot13", "hex"],
            ["b64", "caesar5", "b64"],
            ["b32", "atbash", "hex"],
            ["hex", "reverse", "b64"],
            ["b64", "affine", "hex"],
        ]
        for chain in chains:
            with self.subTest(chain=" -> ".join(chain)):
                self.assertTrue(solved(chain))

    def test_cipher_that_changes_the_encoding(self):
        # Caesar on hex text turns a-f into other letters, so the text then
        # looks like Base64. Undoing the cipher must give hex again.
        chains = [
            ["hex", "caesar5", "b64"],
            ["hex", "atbash", "b64"],
            ["hex", "affine", "b64"],
        ]
        for chain in chains:
            with self.subTest(chain=" -> ".join(chain)):
                self.assertTrue(solved(chain))


if __name__ == "__main__":
    unittest.main()
