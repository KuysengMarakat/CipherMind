"""Number-theory helpers: extended GCD, modular inverse, CRT, integer root."""

import unittest
from math import gcd

from maths.number_theory import (
    chinese_remainder, extended_gcd, integer_nth_root, modular_inverse,
)


class ExtendedGcdTests(unittest.TestCase):
    def test_textbook_example(self):
        # 240 * (-9) + 46 * 47 = 2
        self.assertEqual(extended_gcd(240, 46), (2, -9, 47))

    def test_identity_holds_for_many_pairs(self):
        for a in range(0, 60):
            for b in range(0, 60):
                with self.subTest(a=a, b=b):
                    g, x, y = extended_gcd(a, b)
                    self.assertEqual(g, gcd(a, b))
                    self.assertEqual(a * x + b * y, g)


class ModularInverseTests(unittest.TestCase):
    def test_affine_example(self):
        self.assertEqual(modular_inverse(5, 26), 21)

    def test_every_valid_affine_key_has_an_inverse(self):
        for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
            with self.subTest(a=a):
                self.assertEqual(a * modular_inverse(a, 26) % 26, 1)

    def test_matches_python_for_rsa_sized_numbers(self):
        e = 65537
        phi = (2 ** 521 - 2) * (2 ** 607 - 2)   # (p - 1)(q - 1) for two primes
        d = modular_inverse(e, phi)
        self.assertEqual(d, pow(e, -1, phi))
        self.assertEqual(e * d % phi, 1)

    def test_negative_and_large_values_are_reduced(self):
        # -21 is the same as 5 modulo 26, and so is 31.
        self.assertEqual(modular_inverse(-21, 26), 21)
        self.assertEqual(modular_inverse(31, 26), 21)

    def test_no_inverse(self):
        for a, modulus in ((2, 26), (13, 26), (0, 7), (6, 9)):
            with self.subTest(a=a, modulus=modulus):
                with self.assertRaises(ValueError):
                    modular_inverse(a, modulus)

    def test_bad_modulus(self):
        with self.assertRaises(ValueError):
            modular_inverse(3, 1)


class ChineseRemainderTests(unittest.TestCase):
    def test_textbook_example(self):
        # Sun Tzu's problem: remainders 2, 3, 2 for moduli 3, 5, 7.
        self.assertEqual(chinese_remainder([2, 3, 2], [3, 5, 7]), 23)

    def test_recovers_a_known_number(self):
        moduli = [101, 103, 107, 109]
        secret = 123_456_789 % (101 * 103 * 107 * 109)
        remainders = [secret % m for m in moduli]
        self.assertEqual(chinese_remainder(remainders, moduli), secret)

    def test_single_modulus(self):
        self.assertEqual(chinese_remainder([12], [5]), 2)

    def test_moduli_must_be_coprime(self):
        with self.assertRaises(ValueError):
            chinese_remainder([1, 2], [6, 9])

    def test_lengths_must_match(self):
        with self.assertRaises(ValueError):
            chinese_remainder([1, 2], [3])
        with self.assertRaises(ValueError):
            chinese_remainder([], [])


class IntegerRootTests(unittest.TestCase):
    def test_exact_and_rounded_down(self):
        self.assertEqual(integer_nth_root(27, 3), 3)
        self.assertEqual(integer_nth_root(28, 3), 3)
        self.assertEqual(integer_nth_root(63, 3), 3)
        self.assertEqual(integer_nth_root(64, 3), 4)

    def test_very_large_number(self):
        m = int.from_bytes(b"CTF{exact_root_of_a_big_number}", "big")
        self.assertEqual(integer_nth_root(m ** 3, 3), m)
        self.assertEqual(integer_nth_root(m ** 3 + 1, 3), m)
        self.assertEqual(integer_nth_root(m ** 3 - 1, 3), m - 1)

    def test_small_values(self):
        self.assertEqual(integer_nth_root(0, 5), 0)
        self.assertEqual(integer_nth_root(1, 5), 1)
        self.assertEqual(integer_nth_root(99, 1), 99)

    def test_bad_input(self):
        for value, exponent in ((-1, 2), (8, 0), (8.0, 3), (8, 1.5)):
            with self.subTest(value=value, exponent=exponent):
                with self.assertRaises(ValueError):
                    integer_nth_root(value, exponent)


if __name__ == "__main__":
    unittest.main()
