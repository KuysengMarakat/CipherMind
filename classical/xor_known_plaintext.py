"""
Known-plaintext attack on XOR using a flag prefix (proposal Section 3.3).

If the plaintext starts with a known prefix such as "CTF{", then
ciphertext XOR prefix gives the key bytes, because (p XOR k) XOR p = k.
This works even when the text is too short for statistics.
"""

import re

from classical.xor import xor_bytes

FLAG_PREFIXES = (b"CTF{", b"flag{", b"FLAG{", b"picoCTF{", b"HTB{", b"THM{")


def printable_ratio(data):
    """Fraction of bytes that are printable ASCII (or tab/newline)."""

    if not data:
        return 0.0

    good = 0

    for byte in data:
        if 32 <= byte <= 126 or byte in (9, 10, 13):
            good += 1

    return good / len(data)


def looks_like_flag(plaintext, prefix):
    """Prefix, then visible non-space characters, ending with "}"."""

    pattern = re.escape(prefix) + rb"[\x21-\x7e]*\}"

    return re.fullmatch(pattern, plaintext.strip()) is not None


def key_from_prefix(ciphertext, prefix, key_length):
    """The first key_length key bytes: ciphertext byte XOR known plaintext byte."""

    key = []

    for index in range(key_length):
        key.append(ciphertext[index] ^ prefix[index])

    return bytes(key)


def recover_xor_with_prefix(ciphertext, prefixes=FLAG_PREFIXES, min_printable=0.95):
    """Try each known prefix and each key length up to the prefix length.

    Returns {"key", "key_hex", "plaintext", "prefix"} for the first key that
    turns the whole ciphertext into a printable flag, or None.
    """

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    # XOR output is mostly unprintable. Readable input is handled by other
    # steps; trying it here would turn normal text into false "flags".
    if printable_ratio(ciphertext) >= 0.9:
        return None

    for prefix in prefixes:

        if len(ciphertext) <= len(prefix):
            continue

        # Shortest key first, so the simplest answer wins
        for key_length in range(1, len(prefix) + 1):

            key = key_from_prefix(ciphertext, prefix, key_length)
            plaintext = xor_bytes(ciphertext, key)

            if (
                looks_like_flag(plaintext, prefix)
                and printable_ratio(plaintext) >= min_printable
            ):
                return {
                    "key": key,
                    "key_hex": key.hex(),
                    "plaintext": plaintext,
                    "prefix": prefix.decode(),
                }

    return None
