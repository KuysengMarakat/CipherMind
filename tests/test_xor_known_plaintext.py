"""XOR known-plaintext attack using a flag prefix (proposal Section 3.3)."""

import subprocess
import sys
import unittest

from classical.xor import xor_encrypt
from classical.xor_known_plaintext import recover_xor_with_prefix
from core.search import run_search
from reporting.solve_script import build_solve_script


class RecoverTests(unittest.TestCase):
    def test_keys_of_different_lengths(self):
        cases = [
            (b"CTF{single_byte_key}", b"\x42"),
            (b"CTF{three_byte_key}", b"key"),
            (b"flag{two_byte_key_ok}", b"ab"),
            (b"picoCTF{seven_byte_key}", b"secret!"),
        ]
        for flag, key in cases:
            with self.subTest(key=key):
                result = recover_xor_with_prefix(xor_encrypt(flag, key))
                self.assertIsNotNone(result)
                self.assertEqual(result["plaintext"], flag)
                self.assertEqual(result["key"], key)

    def test_readable_text_is_not_attacked(self):
        # A Caesar-shifted flag is printable text, not XOR output;
        # the attack must not invent a fake flag from it.
        self.assertIsNone(recover_xor_with_prefix(b"HYK{fsd_twijw_btwpx}"))

    def test_random_bytes_give_nothing(self):
        self.assertIsNone(recover_xor_with_prefix(bytes(range(200, 230))))


class SearchTests(unittest.TestCase):
    def test_search_solves_and_script_reproduces(self):
        ciphertext = xor_encrypt(b"CTF{xor_flag_prefix}", b"key").hex()
        report = run_search(ciphertext, max_depth=3, flag_pattern=r"CTF\{[^}]+\}")
        best = report["results"][0]
        self.assertEqual(best.text, "CTF{xor_flag_prefix}")
        self.assertEqual(best.status, "VERIFIED")

        script = build_solve_script(ciphertext, best.steps)
        output = subprocess.run(
            [sys.executable, "-I", "-c", script],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout.strip()
        self.assertEqual(output, "CTF{xor_flag_prefix}")


if __name__ == "__main__":
    unittest.main()
