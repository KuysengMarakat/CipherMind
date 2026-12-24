"""Bounded, local dictionary auditing for common password digests.

This module is intended for CTF exercises and hashes the user owns or is
explicitly authorized to audit. It does not reverse a hash mathematically; it
hashes candidate passwords and compares the results.
"""
import hashlib
import itertools
import os
from pathlib import Path
import struct

from modern.hash_identifier import identify_hash


# Common leetspeak letter swaps, used to turn a dictionary word into the
# password that was really used, for example "alpha" -> "@lph4".
LEET_MAP = {
    "a": ("@", "4"), "e": ("3",), "i": ("1", "!"), "o": ("0",),
    "s": ("$", "5"), "t": ("7",), "l": ("1",), "g": ("9",), "b": ("8",),
}


def leet_variants(word, max_combinations=64):
    """Yield leetspeak variants of one short word (each letter kept or swapped).

    Only short words are expanded, and a word is skipped when it would make
    more than max_combinations variants, so the work stays bounded.
    """
    if not word or len(word) > 12:
        return
    choices = []
    total = 1
    for char in word:
        swaps = LEET_MAP.get(char.lower())
        options = (char,) + swaps if swaps else (char,)
        choices.append(options)
        total *= len(options)
        if total > max_combinations:
            return
    if total <= 1:
        return
    for combo in itertools.product(*choices):
        variant = "".join(combo)
        if variant != word:
            yield variant


# Small, predictable first-pass list. The bundled English dictionary is tried
# after these candidates for fast, unsalted digests.
COMMON_CANDIDATES = (
    "123456", "password", "123456789", "12345678", "qwerty",
    "12345", "1234567", "111111", "123123", "admin",
    "letmein", "welcome", "monkey", "dragon", "login",
    "abc123", "password1", "iloveyou", "hello", "world",
    "test", "secret", "guest", "root", "changeme",
    "computer", "security", "cryptography", "student", "hello123",
)

# A small, deterministic mutation set catches common CTF/password patterns
# without turning the default audit into an unbounded brute-force operation.
COMMON_SUFFIXES = (
    "!", "@", "#", "$", "1", "12", "123", "123!", "@123",
)


# Raw digest formats we can test by hashing candidates. The names match the
# format names returned by identify_hash.
RAW_HASH_FORMATS = (
    "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "NTLM",
)


def raw_hash(name, candidate):
    """Hash one candidate the way the named raw format would, as hex text.

    NTLM is MD4 of the UTF-16-LE password; every other format is a plain
    hashlib digest of the UTF-8 password.
    """
    if name == "NTLM":
        return md4(candidate.encode("utf-16le")).hex()
    # Format names like "SHA-256" map to hashlib names like "sha256".
    hashlib_name = name.lower().replace("-", "")
    return hashlib.new(hashlib_name, candidate.encode("utf-8")).hexdigest()


def _rotate_left(value, count):
    """Rotate a 32-bit value left by count bits (used by MD4)."""
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def md4(message):
    """Return the MD4 digest (needed for NTLM hash verification).

    MD4 is implemented here only for compatibility with legacy NTLM hashes.
    It must not be used for new security designs.
    """
    if not isinstance(message, bytes):
        raise TypeError("MD4 input must be bytes")

    original_bit_length = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded.extend(struct.pack("<Q", original_bit_length))

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for offset in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[offset:offset + 64])
        a, b, c, d = a0, b0, c0, d0

        # Round 1: F(x,y,z) = (x & y) | (~x & z)
        shifts = (3, 7, 11, 19)
        for i in range(16):
            if i % 4 == 0:
                a = _rotate_left(a + ((b & c) | (~b & d)) + x[i], shifts[i % 4])
            elif i % 4 == 1:
                d = _rotate_left(d + ((a & b) | (~a & c)) + x[i], shifts[i % 4])
            elif i % 4 == 2:
                c = _rotate_left(c + ((d & a) | (~d & b)) + x[i], shifts[i % 4])
            else:
                b = _rotate_left(b + ((c & d) | (~c & a)) + x[i], shifts[i % 4])

        # Round 2: G(x,y,z) = (x & y) | (x & z) | (y & z)
        order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        shifts = (3, 5, 9, 13)
        for i, k in enumerate(order):
            if i % 4 == 0:
                a = _rotate_left(a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999, shifts[i % 4])
            elif i % 4 == 1:
                d = _rotate_left(d + ((a & b) | (a & c) | (b & c)) + x[k] + 0x5A827999, shifts[i % 4])
            elif i % 4 == 2:
                c = _rotate_left(c + ((d & a) | (d & b) | (a & b)) + x[k] + 0x5A827999, shifts[i % 4])
            else:
                b = _rotate_left(b + ((c & d) | (c & a) | (d & a)) + x[k] + 0x5A827999, shifts[i % 4])

        # Round 3: H(x,y,z) = x ^ y ^ z
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        shifts = (3, 9, 11, 15)
        for i, k in enumerate(order):
            if i % 4 == 0:
                a = _rotate_left(a + (b ^ c ^ d) + x[k] + 0x6ED9EBA1, shifts[i % 4])
            elif i % 4 == 1:
                d = _rotate_left(d + (a ^ b ^ c) + x[k] + 0x6ED9EBA1, shifts[i % 4])
            elif i % 4 == 2:
                c = _rotate_left(c + (d ^ a ^ b) + x[k] + 0x6ED9EBA1, shifts[i % 4])
            else:
                b = _rotate_left(b + (c ^ d ^ a) + x[k] + 0x6ED9EBA1, shifts[i % 4])

        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF

    return struct.pack("<4I", a0, b0, c0, d0)


# --- Candidate password sources -------------------------------------------
# The sources below are tried in a fixed order. Each one yields
# (candidate, source) pairs; _candidate_sources chains them and removes
# duplicates, so the order and the "tested" count stay predictable.

def _dictionary_path():
    """Return the path to the bundled English wordlist (it may be missing)."""
    return Path(__file__).resolve().parent.parent / "data" / "english_words.txt"


def _configured_wordlist_candidates(wordlist_path):
    """Yield words from a user-supplied or environment wordlist, if any.

    A user list is tried first, which matters for slow password hashes
    where the candidate budget is intentionally small.
    """
    configured = wordlist_path or os.environ.get("CIPHERMIND_WORDLIST")
    if not configured:
        return
    path = Path(configured).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Wordlist does not exist: {path}")
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            candidate = line.rstrip("\r\n")
            if candidate:
                yield candidate, str(path)


def _common_candidates():
    """Yield the small built-in list of very common passwords."""
    for candidate in COMMON_CANDIDATES:
        yield candidate, "built-in common candidates"


def _mutation_candidates():
    """Yield capitalisation and common-suffix mutations of the common list.

    This catches patterns such as "Hello" or "hello@" before scanning the
    larger bundled dictionary.
    """
    for base in COMMON_CANDIDATES:
        for candidate in (base.capitalize(), base.upper()):
            yield candidate, "built-in common mutations"
        for suffix in COMMON_SUFFIXES:
            for candidate in (base + suffix, base.capitalize() + suffix):
                yield candidate, "built-in common mutations"


def _dictionary_candidates():
    """Yield every word from the bundled English dictionary, if present."""
    path = _dictionary_path()
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            candidate = line.rstrip("\r\n")
            if candidate:
                yield candidate, "bundled English dictionary"


def _leet_candidates(include_dictionary):
    """Yield leetspeak variants of the common words and dictionary words.

    Tried last so plain-word recovery is unchanged; reaching these needs a
    larger candidate budget.
    """
    bases = list(COMMON_CANDIDATES)
    if include_dictionary:
        path = _dictionary_path()
        if path.is_file():
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.strip():
                        bases.append(line.rstrip("\r\n"))
    for base in bases:
        for variant in leet_variants(base):
            yield variant, "built-in leetspeak mutations"


def _candidate_sources(wordlist_path=None, include_dictionary=True):
    """Yield unique (candidate, source) pairs from all sources in order.

    A generator is used so a huge wordlist is streamed, not held in memory.
    The order and de-duplication are part of the tested behaviour, so keep
    the first time a candidate appears and skip every later repeat.
    """
    phases = [
        _configured_wordlist_candidates(wordlist_path),
        _common_candidates(),
        _mutation_candidates(),
    ]
    if include_dictionary:
        phases.append(_dictionary_candidates())
    phases.append(_leet_candidates(include_dictionary))

    seen = set()
    for phase in phases:
        for candidate, source in phase:
            if candidate and candidate not in seen:
                seen.add(candidate)
                yield candidate, source


def crack_raw_digest(digest, wordlist_path=None, max_candidates=50000):
    """Try a bounded dictionary against an unsalted raw digest.

    Supports MD5, NTLM, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512.
    A match is a candidate recovery, not proof of the original plaintext when
    the format itself is ambiguous (for example, MD5 versus NTLM).
    """
    if not isinstance(digest, str):
        raise TypeError("Digest must be text")
    digest = digest.strip().lower()
    formats = identify_hash(digest)
    algorithms = [name for name in formats if name in RAW_HASH_FORMATS]
    if not algorithms:
        raise ValueError("Input is not a supported raw hexadecimal digest")
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or max_candidates < 1:
        raise ValueError("max_candidates must be a positive integer")

    tested = 0
    for candidate, source in _candidate_sources(wordlist_path, include_dictionary=True):
        if tested >= max_candidates:
            break
        tested += 1
        for algorithm in algorithms:
            if raw_hash(algorithm, candidate).lower() == digest:
                return {
                    "matched": True,
                    "candidate": candidate,
                    "algorithm": algorithm,
                    "possible_algorithms": formats,
                    "tested": tested,
                    "source": source,
                    "limit_reached": False,
                }

    return {
        "matched": False,
        "candidate": None,
        "algorithm": None,
        "possible_algorithms": formats,
        "tested": tested,
        "source": "configured and bundled wordlists",
        "limit_reached": tested >= max_candidates,
    }


def audit_encoded_password_hash(encoded_hash, wordlist_path=None, max_candidates=25):
    """Try a small bounded candidate list against bcrypt/Argon2 hashes.

    Slow password hashes are deliberately limited to a small default number
    of candidates. A user-supplied wordlist may be provided explicitly.
    """
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or max_candidates < 1:
        raise ValueError("max_candidates must be a positive integer")

    from modern.hashing import verify_password_hash

    formats = identify_hash(encoded_hash)
    tested = 0
    try:
        for candidate, source in _candidate_sources(wordlist_path, include_dictionary=False):
            if tested >= max_candidates:
                break
            tested += 1
            if verify_password_hash(candidate, encoded_hash):
                return {
                    "matched": True,
                    "candidate": candidate,
                    "algorithm": formats[0] if formats else "unknown",
                    "possible_algorithms": formats,
                    "tested": tested,
                    "source": source,
                    "limit_reached": False,
                }
    except RuntimeError as error:
        return {
            "matched": False,
            "candidate": None,
            "algorithm": formats[0] if formats else "unknown",
            "possible_algorithms": formats,
            "tested": tested,
            "source": "dependency unavailable",
            "error": str(error),
            "limit_reached": False,
        }

    return {
        "matched": False,
        "candidate": None,
        "algorithm": formats[0] if formats else "unknown",
        "possible_algorithms": formats,
        "tested": tested,
        "source": "built-in common candidates",
        "limit_reached": tested >= max_candidates,
    }
