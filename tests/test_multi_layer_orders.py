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


LAYERS = {
    "hex": lambda s: s.encode().hex(),
    "b64": lambda s: base64.b64encode(s.encode()).decode(),
    "b32": lambda s: base64.b32encode(s.encode()).decode(),
    "rot13": lambda s: caesar(s, 13),
    "caesar5": lambda s: caesar(s, 5),
    "atbash": atbash,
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

    def test_keyless_cipher_between_encodings(self):
        # The middle layer still looks like an encoding (ROT13 of Base64 is
        # valid Base64), so a direct decode gives junk. The search must try
        # Reverse / Atbash / Caesar there and keep the one that decodes.
        chains = [
            ["b64", "rot13", "hex"],
            ["b64", "caesar5", "b64"],
            ["b64", "caesar5", "hex"],
            ["b32", "atbash", "hex"],
            ["b32", "rot13", "b64"],
            ["b64", "atbash", "b32"],
            ["b64", "reverse", "b64"],
            ["hex", "reverse", "b64"],
            # Atbash on hex text gives letters outside a-f, so the middle
            # layer first looks like Base64, not hex.
            ["hex", "atbash", "b64"],
        ]
        for chain in chains:
            with self.subTest(chain=" -> ".join(chain)):
                self.assertTrue(solved(chain))


if __name__ == "__main__":
    unittest.main()
