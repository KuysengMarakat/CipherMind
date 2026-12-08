"""The simple page's API returns plain-language results in order."""

import unittest

from backend.simple_api import describe_step, flag_pattern, solve_for_people


class SimpleApiTests(unittest.TestCase):
    def test_multi_layer_steps_in_order(self):
        result = solve_for_people(
            "5545645465336b3062444e6c4e563877633139774d48457a66513d3d"
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["status_title"], "Solved")
        self.assertEqual(result["answer"], "CTF{l4y3r5_0f_c0d3}")
        self.assertEqual(
            [step["title"] for step in result["steps"]],
            ["Hex decoding", "Base64 decoding", "ROT13 (Caesar shift 13)"],
        )
        # Each step shows what came out of it.
        self.assertEqual(result["steps"][1]["output"], "PGS{y4l3e5_0s_p0q3}")
        # The simple page hides internals: no solve script.
        self.assertNotIn("script", result)

    def test_every_step_has_a_plain_explanation(self):
        result = solve_for_people("JAM{jpwoly_alza_mshn}")
        for step in result["steps"]:
            self.assertTrue(step["title"])
            self.assertTrue(step["how"].endswith("."))

    def test_long_answer_is_not_cut_short(self):
        import base64
        long_flag = "CTF{" + "a" * 400 + "}"
        result = solve_for_people(base64.b64encode(long_flag.encode()).decode())
        self.assertEqual(result["answer"], long_flag)

    def test_aes_note_is_plain_language(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        encryptor = Cipher(algorithms.AES(b"YELLOW SUBMARINE"), modes.ECB()).encryptor()
        ciphertext = encryptor.update(b"SIXTEEN BYTE MSG" * 4) + encryptor.finalize()
        result = solve_for_people(ciphertext.hex())
        self.assertIn("secret key", result["note"])
        for jargon in ("(s)", "ECB", "IV", "16-byte"):
            self.assertNotIn(jargon, result["note"])

    def test_plain_english_says_nothing_to_decode(self):
        result = solve_for_people("the meeting is at dawn near the old bridge")
        self.assertEqual(result["status"], "unsolved")
        self.assertIn("plain English", result["note"])

    def test_random_bytes_get_an_honest_note(self):
        result = solve_for_people(bytes(range(7, 103)).hex())
        self.assertEqual(result["status"], "unsolved")
        self.assertIsNone(result["answer"])
        self.assertTrue(result["note"])

    def test_short_clean_decodes_are_shown(self):
        # A keyless decode of a short word is trustworthy, not "not solved".
        for text, answer in [("48656c6c6f", "Hello"), ("SGVsbG8=", "Hello"),
                             ("01001000 01101001", "Hi")]:
            with self.subTest(text=text):
                result = solve_for_people(text)
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["answer"], answer)

    def test_any_answer_not_only_flags(self):
        # Names, passwords and IDs are not dictionary words, but a clean
        # keyless decode of them is still the answer.
        import base64

        for plain in ("Vathanak", "x9Kq!2zP", "Student-2026-042"):
            for encoded in (base64.b32encode(plain.encode()).decode(), plain.encode().hex()):
                with self.subTest(plain=plain, encoded=encoded):
                    result = solve_for_people(encoded)
                    self.assertEqual(result["answer"], plain)
                    self.assertEqual(result["status"], "partial")

    def test_middle_layer_is_not_the_answer(self):
        # hex of Base64: the Base64 text is a middle layer, keep decoding.
        import base64

        result = solve_for_people(base64.b64encode(b"Vathanak").hex())
        self.assertEqual(result["answer"], "Vathanak")
        self.assertEqual(len(result["steps"]), 2)

    def test_weak_rsa_is_solved(self):
        import random

        def is_prime(n):
            if n < 2:
                return False
            for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
                if n % p == 0:
                    return n == p
            d, s = n - 1, 0
            while d % 2 == 0:
                d //= 2
                s += 1
            for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
                x = pow(a, d, n)
                if x in (1, n - 1):
                    continue
                for _ in range(s - 1):
                    x = pow(x, 2, n)
                    if x == n - 1:
                        break
                else:
                    return False
            return True

        rng = random.Random(3)

        def prime(bits):
            x = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            while not is_prime(x):
                x += 2
            return x

        # e = 3 with a short message: m**3 is smaller than n.
        m = int.from_bytes(b"CTF{web_rsa}", "big")
        n = prime(512) * prime(512)
        result = solve_for_people(f"n = {n}\ne = 3\nc = {pow(m, 3, n)}")
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["answer"], "CTF{web_rsa}")
        self.assertEqual(result["method"], "RSA")
        self.assertTrue(result["steps"][0]["title"].startswith("RSA weakness"))

    def test_hash_not_in_wordlist_is_called_a_hash(self):
        # The value from the web page: MD5-length, not a common password.
        result = solve_for_people("cc5de99bd566494e901778593147050a")
        self.assertEqual(result["status"], "unsolved")
        self.assertEqual(result["method"], "Hash")
        self.assertIn("hash", result["note"])
        self.assertIn("MD5", result["note"])
        self.assertNotIn("AES", result["note"])

    def test_common_password_hash_is_still_solved(self):
        import hashlib

        result = solve_for_people(hashlib.md5(b"password").hexdigest())
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["answer"], "password")

    def test_wordlist_cracks_a_hash_not_in_the_default_list(self):
        import hashlib
        import os
        import tempfile

        secret = "zq7-not-a-common-word"           # not in the built-in lists
        digest = hashlib.md5(secret.encode()).hexdigest()

        # Without a wordlist: not solved.
        self.assertEqual(solve_for_people(digest)["status"], "unsolved")

        # With a wordlist that contains the word: solved.
        handle = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        handle.write("first\nsecond\n" + secret + "\n")
        handle.close()
        try:
            result = solve_for_people(digest, wordlist=handle.name)
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["answer"], secret)
            self.assertEqual(result["method"], "Hash")
        finally:
            os.unlink(handle.name)

    def test_missing_wordlist_gives_a_friendly_error(self):
        import hashlib

        digest = hashlib.md5(b"anything").hexdigest()
        result = solve_for_people(digest, wordlist="/no/such/file.txt")
        self.assertEqual(result["status"], "unsolved")
        self.assertIn("not found", result["note"])

    def test_flag_prefix_option(self):
        self.assertEqual(flag_pattern("HTB{"), r"HTB\{[^}]*\}")
        self.assertEqual(flag_pattern("HTB"), r"HTB\{[^}]*\}")

    def test_keyed_steps_name_the_key(self):
        self.assertEqual(describe_step("Caesar (Shift 7)", {"shift": 7})[0], "Caesar cipher, shift 7")
        self.assertEqual(describe_step("Vigenere Automatic Analysis", {"key": "LEMON"})[0], "Vigenère cipher, key LEMON")


if __name__ == "__main__":
    unittest.main()
