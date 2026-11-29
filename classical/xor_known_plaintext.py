"""
Known-plaintext attack on XOR using a flag prefix (proposal Section 3.3).

If the plaintext starts with a known prefix such as "CTF{", then
ciphertext XOR prefix gives the key bytes directly, because
(p XOR k) XOR p = k. This works for single-byte and short
repeating keys, even when the text is too short for statistics.
"""

import re

from classical.xor import xor_bytes

FLAG_PREFIXES = (b"CTF{", b"flag{", b"FLAG{", b"picoCTF{", b"HTB{", b"THM{")


def printable_ratio(data):
    """Fraction of bytes that are printable ASCII (or tab/newline)."""
    if not data:
        return 0.0
    good = sum(32 <= b <= 126 or b in (9, 10, 13) for b in data)
    return good / len(data)


def looks_like_flag(plaintext, prefix):
    """Prefix, then visible non-space characters, ending with "}"."""
    pattern = re.escape(prefix) + rb"[\x21-\x7e]*\}"
    return re.fullmatch(pattern, plaintext.strip()) is not None


def recover_xor_with_prefix(ciphertext, prefixes=FLAG_PREFIXES, min_printable=0.95):
    """
    Try each known prefix and each key length up to the prefix length.

    Returns {"key", "key_hex", "plaintext", "prefix"} for the first key
    that turns the whole ciphertext into a flag-shaped, printable text,
    or None.
    """
    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    # XOR output is mostly unprintable. If the bytes are already
    # readable text, other steps handle them; trying here would turn
    # ordinary text into false "flags" with a tiny key.
    if printable_ratio(ciphertext) >= 0.9:
        return None

    for prefix in prefixes:
        if len(ciphertext) <= len(prefix):
            continue

        # Shortest key first, so the simplest explanation wins.
        for key_length in range(1, len(prefix) + 1):
            key = bytes(
                c ^ p for c, p in zip(ciphertext[:key_length], prefix[:key_length])
            )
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
