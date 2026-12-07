"""
Number-theory helpers used by the cipher code.

These are the standard textbook algorithms from the cryptography course:

    extended_gcd       gcd(a, b) and the numbers x, y with a*x + b*y = gcd
    modular_inverse    the number that undoes multiplication modulo m
    chinese_remainder  one number from its remainders modulo several moduli
    integer_nth_root   exact whole-number root of a very large integer

Affine decryption needs a modular inverse (modulo 26). RSA needs one to
build the private exponent d from e, and an exact integer root for the
small-exponent check. Everything here uses plain Python integers, so it
works for numbers of any size.
"""


def extended_gcd(a, b):
    """Return (g, x, y) where g = gcd(a, b) and a*x + b*y = g.

    This is the extended Euclidean algorithm. It repeats the step
    "replace (a, b) by (b, a mod b)" and keeps track of how each
    remainder is built from the original a and b.
    """
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    return old_r, old_x, old_y


def modular_inverse(a, modulus):
    """Return x with (a * x) % modulus == 1.

    The inverse exists only when gcd(a, modulus) is 1. For example
    5 has the inverse 21 modulo 26, because 5 * 21 = 105 = 4 * 26 + 1.
    """
    if modulus < 2:
        raise ValueError("modulus must be at least 2")
    g, x, _ = extended_gcd(a % modulus, modulus)
    if g != 1:
        raise ValueError("No modular inverse exists")
    return x % modulus


def chinese_remainder(remainders, moduli):
    """Return the x in range(product of moduli) with x % m_i == r_i for all i.

    The moduli must be pairwise coprime (no two share a factor).
    Example: x % 3 == 2, x % 5 == 3 and x % 7 == 2 gives x = 23.
    """
    if len(remainders) != len(moduli) or not moduli:
        raise ValueError("give one remainder for each modulus")
    x, product = 0, 1
    for remainder, modulus in zip(remainders, moduli):
        if modulus < 2:
            raise ValueError("every modulus must be at least 2")
        # Keep x fixed modulo the product so far, and add a multiple of
        # that product to make x correct modulo the new modulus as well.
        try:
            inverse = modular_inverse(product, modulus)
        except ValueError:
            raise ValueError("moduli must be pairwise coprime") from None
        step = ((remainder - x) * inverse) % modulus
        x += product * step
        product *= modulus
    return x


def integer_nth_root(value, exponent):
    """Return floor(value ** (1/exponent)) using integer arithmetic.

    Floating-point roots lose precision on 2048-bit numbers, so this
    uses a binary search on whole numbers instead.
    """
    if not isinstance(value, int) or value < 0:
        raise ValueError("value must be a non-negative integer")
    if not isinstance(exponent, int) or exponent < 1:
        raise ValueError("exponent must be a positive integer")
    if value < 2 or exponent == 1:
        return value
    low, high = 0, 1
    while high ** exponent <= value:
        high *= 2
    while low + 1 < high:
        middle = (low + high) // 2
        if middle ** exponent <= value:
            low = middle
        else:
            high = middle
    return low
