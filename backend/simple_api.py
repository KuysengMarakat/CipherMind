"""
Plain-language results for the simple solve page (webapp/).

Runs the same engine as the command-line tool and returns only what a user
needs: the status in plain words, the answer, and each method used, in order,
with a one-sentence explanation and what it produced.
"""

import re
import time

from core.search import run_search
from modern.encryption_hint import modern_encryption_hint
from modern.hash_cracking import crack_raw_digest
from modern.hash_identifier import identify_hash
from modern.rsa_solver import looks_like_rsa, solve_rsa
from scoring.plaintext_detection import is_likely_english_plaintext
from scoring.word_score import calculate_word_score

DEFAULT_FLAG_PATTERN = r"(?i)\b(?:flag|ctf|[a-z]+ctf|htb|thm)\{[^{}]+\}"

PREVIEW_CHARS = 240

# These hashes are slow to check on purpose, so no guessing is tried.
PASSWORD_HASH_FORMATS = ("bcrypt", "Argon2id", "Argon2i", "Argon2d")

STATUS_TEXT = {
    "verified": (
        "Solved",
        "The flag format matched, and every step was checked again from the start.",
    ),
    "partial": (
        "Probably solved",
        "This is a clean, readable result. There is no flag format to check it "
        "against, so it is marked as probably correct.",
    ),
    "unsolved": (
        "Not solved",
        "None of the methods produced a convincing result.",
    ),
}

STATUS_ID = {"VERIFIED": "verified", "PARTIALLY VERIFIED": "partial", "UNSOLVED": "unsolved"}

# Plugin name -> (title, what it did). Plugins with a key are handled in describe_step().
SIMPLE_STEPS = {
    "Hexadecimal": ("Hex decoding", "Turned each pair of hex digits (0-9, a-f) back into one character."),
    "Base64": ("Base64 decoding", "Turned Base64 text (A-Z, a-z, 0-9, + and /) back into the original bytes."),
    "Base32": ("Base32 decoding", "Turned Base32 text (A-Z and 2-7) back into the original bytes."),
    "Base58": ("Base58 decoding", "Turned Base58 text (the Bitcoin alphabet) back into the original bytes."),
    "Base85": ("Base85 decoding", "Turned Base85 text back into the original bytes."),
    "Binary": ("Binary decoding", "Read every group of 8 bits (0s and 1s) as one character."),
    "Octal": ("Octal decoding", "Read each base-8 number as one character."),
    "Decimal": ("Decimal decoding", "Read each number from 0 to 255 as one character."),
    "URL encoding": ("URL decoding", "Replaced %XX codes with the characters they stand for."),
    "HTML entities": ("HTML entity decoding", "Replaced codes such as &#123; with the real characters."),
    "Morse code": ("Morse code", "Read the dots and dashes as letters and digits."),
    "Reverse": ("Reversed text", "Read the text backwards."),
    "Base64 + decompress": ("Base64 decoding and decompression", "Decoded the Base64, then unpacked the gzip or zlib data inside."),
    "Hex + decompress": ("Hex decoding and decompression", "Decoded the hex, then unpacked the gzip or zlib data inside."),
    "Atbash": ("Atbash cipher", "Swapped each letter with its mirror in the alphabet (A and Z, B and Y, and so on)."),
}

PLAIN_ENGLISH_NOTE = "This already reads as plain English, so there was nothing to decode."

SHORT_TEXT_NOTE = "This is the most likely answer, but the text is short, so it can't be completely sure."


# ---- small text helpers ----------------------------------------------

def flag_pattern(prefix):
    """Turn an optional prefix such as 'CTF{' into a search pattern."""
    prefix = (prefix or "").strip()
    if not prefix:
        return DEFAULT_FLAG_PATTERN
    if not prefix.endswith("{"):
        prefix += "{"
    return re.escape(prefix) + r"[^}]*\}"


def full_text(data):
    """The complete answer: text when readable, otherwise hexadecimal."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()


def preview(data):
    """Readable, shortened view of a step's output."""
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return f"{len(data)} bytes of binary data"
    else:
        text = data
    if len(text) > PREVIEW_CHARS:
        return text[:PREVIEW_CHARS] + " …"
    return text


def _count_letters(text):
    """Count how many characters in the text are letters."""
    letters = 0
    for character in text:
        if character.isalpha():
            letters += 1
    return letters


# ---- plain-language explanations ---------------------------------------

def describe_step(name, params):
    """Return (title, explanation) in plain words for one engine step."""
    if name in SIMPLE_STEPS:
        return SIMPLE_STEPS[name]

    if name.startswith("Caesar"):
        shift = params.get("shift", "?")
        if shift == 13:
            title = "ROT13 (Caesar shift 13)"
        else:
            title = f"Caesar cipher, shift {shift}"
        return title, f"Moved every letter back {shift} places in the alphabet. The shift was found by trying all 25."

    if name.startswith("Affine"):
        a_value = params.get("a", "?")
        b_value = params.get("b", "?")
        return (f"Affine cipher, a = {a_value}, b = {b_value}",
                "Undid the letter formula a·x + b (mod 26). The key was found by trying every possible key.")

    if name.startswith("Vigenere"):
        key = params.get("key", "?")
        return (f"Vigenère cipher, key {key}",
                "Found the key length from repeated letter patterns, then each key letter from English letter frequencies.")

    if "Substitution" in name:
        return ("Substitution cipher",
                "Each letter had been swapped for another. The mapping was improved step by step until the text read as English.")

    if name.startswith("XOR known-plaintext"):
        key = params.get("key_hex", "?")
        return (f"XOR cipher, key {key} (hex)",
                "The text starts with a known flag prefix, which reveals the key directly.")

    if "XOR" in name:
        key = params.get("key_hex", "?")
        return (f"XOR cipher, key {key} (hex)", "Found the repeating key from byte statistics.")

    return name, "Applied this step."


def plain_encryption_note(text):
    """Explain random-looking data in plain words, or return None."""
    hint = modern_encryption_hint(text)
    if not hint:
        return None
    note = ("This looks like modern encryption, such as AES. "
            "It can't be turned back into the message without the secret key.")
    for line in hint:
        if "repeated" in line:
            note += (" Some parts repeat, which suggests it was used in a weak way, "
                     "but that still doesn't reveal the message.")
            break
    return note + " If the challenge came with other files, look there for the key."


def hash_not_found_note(formats):
    """Explain a hash that no guess matched.

    A value of this length could also be AES output (16-byte blocks give the
    same lengths as MD5, SHA-256, SHA-384 and SHA-512), so both are named.
    """
    kinds = " or ".join(formats)
    return (f"This looks like a hash (type: {kinds}), or possibly encrypted data. "
            "Neither can be turned back into the original message: a hash is one-way, "
            "and encryption needs the key. Common passwords and dictionary words were "
            "tried against the hash and none matched, so the original is not a common "
            "word. To crack more, put the path to a bigger password list (such as "
            "rockyou.txt) in the Password list box under Options.")


def _result(status, answer=None, steps=None, note=None, method=None):
    """Build the result dict that the web page shows."""
    title, text = STATUS_TEXT[status]
    return {
        "status": status,
        "status_title": title,
        "status_text": text,
        "answer": answer,
        "method": method,
        "steps": steps or [],
        "note": note,
    }


# ---- RSA ---------------------------------------------------------------

def _solve_rsa(text, pattern):
    """Use the first RSA weakness that recovers the message."""
    for row in solve_rsa(text):
        if row["plaintext"] is None:
            continue
        answer = full_text(row["plaintext"])
        if re.search(pattern, answer):
            status = "verified"
        else:
            status = "partial"
        # Turn the detail into a sentence: capital first letter, full stop.
        detail = row["detail"]
        step = {
            "title": f"RSA weakness: {row['check'].lower()}",
            "how": detail[0].upper() + detail[1:] + ".",
            "output": preview(row["plaintext"]),
        }
        return _result(status, answer, [step], method="RSA")
    return _result(
        "unsolved",
        note="This looks like RSA, but none of the known weaknesses applied. "
             "First check that n, e and c were copied completely, since one missing digit "
             "changes everything. Correctly generated RSA cannot be broken without the private key.",
        method="RSA",
    )


# ---- hashes ------------------------------------------------------------

def _looks_like_digest(text):
    """Return the possible hash types, or [] when the hex is readable text."""
    formats = identify_hash(text)
    if not formats or formats[0] in PASSWORD_HASH_FORMATS:
        return formats
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return []
    printable = 0
    for byte in raw:
        if 32 <= byte <= 126:
            printable += 1
    # A real hash is random bytes, so most of them are not printable.
    if printable / max(len(raw), 1) < 0.9:
        return formats
    return []


def _hash_found(text, formats, crack):
    """Build the 'Solved' result for a hash whose password was found."""
    # The word may come from the user's own list or a built-in one.
    source = crack["source"]
    if "built-in" in source or "dictionary" in source:
        where = "a built-in list"
    else:
        where = "the password list you gave"
    steps = [
        {"title": f"Hash identified: {', '.join(formats)}",
         "how": f"{len(text)} hex characters is the length of this hash type.",
         "output": text},
        {"title": "Password found",
         "how": f"A hash cannot be reversed, so words from {where} were hashed with "
                f"{crack['algorithm']} until one gave exactly this value.",
         "output": crack["candidate"]},
    ]
    return _result("verified", crack["candidate"], steps, method="Hash")


def _solve_hash(text, formats, wordlist=None):
    """Try to find the password behind a hash.

    Returns (result, crack). result is the finished answer, or None when no
    password matched. crack is the guessing report, or None.
    """
    if formats[0] in PASSWORD_HASH_FORMATS:
        return _result(
            "unsolved",
            note="This is a password hash that is designed to be slow to check. "
                 "Hashes cannot be turned back into the password, so it can't be recovered here.",
            method="Hash",
        ), None
    # Big lists such as rockyou put common passwords first, so a user list
    # gets a deep search. Without one, the smaller limit keeps the page fast
    # (some lengths also try the slow NTLM) and still covers every built-in
    # word and its leetspeak variants.
    if wordlist:
        budget = 2_000_000
    else:
        budget = 100_000
    try:
        crack = crack_raw_digest(text, wordlist_path=wordlist, max_candidates=budget)
    except FileNotFoundError:
        return _result(
            "unsolved",
            note=f"The password list file was not found: {wordlist}. "
                 "Check the path, or leave the Password list box empty.",
            method="Hash",
        ), None
    if not crack["matched"]:
        return None, crack
    return _hash_found(text, formats, crack), crack


def _hash_unsolved(text, formats, crack):
    """A hash that no password matched: show the two steps that were tried."""
    tested = crack["tested"] if crack else 0
    steps = [
        {"title": f"Identified as {', '.join(formats)}",
         "how": f"{len(text)} hex characters that are not readable text, so this "
                "is a one-way hash, not an encoding that can be turned back.",
         "output": preview(text)},
        {"title": "Tried to recover the original by guessing",
         "how": f"A hash cannot be reversed, so {tested:,} password guesses were "
                "hashed and compared with this value. None of them matched.",
         "output": "No guess matched."},
    ]
    return _result("unsolved", steps=steps, note=hash_not_found_note(formats), method="Hash")


# ---- decode search -----------------------------------------------------

def clear_short_winner(results):
    """
    True when the top result of a short text is made of real words and
    clearly beats the next guess (for example "Hello" from a Caesar shift).
    Short text is too short for the full English test.
    """
    if not results or not results[0].steps or results[0].text is None:
        return False
    best = results[0]
    scores = best.scores
    letters = _count_letters(best.text)
    runner_up = results[1].quality if len(results) > 1 else 0.0
    return (
        letters >= 3
        and scores.get("word_score", 0.0) >= 0.99
        and scores.get("printable_ratio", 0.0) >= 0.95
        and best.quality - runner_up >= 0.15
    )


def already_plain_text(text):
    """True when the input is already readable English (long or short)."""
    data = text.encode("utf-8")
    if is_likely_english_plaintext(data):
        return True
    # Short input made only of real words, such as "dog" or "hello there".
    letters = _count_letters(text)
    return letters >= 2 and calculate_word_score(data) >= 0.99


def _rerun_outputs(original_text, steps):
    """Apply each step again from the input and collect every output."""
    outputs = []
    current = original_text
    for step in steps:
        if current is None or step.plugin_object is None:
            outputs.append(None)
            continue
        output = step.plugin_object.apply(current)
        if isinstance(output, str):
            output = output.encode("utf-8")
        outputs.append(output)
        try:
            current = output.decode("utf-8")
        except UnicodeDecodeError:
            current = None
    return outputs


def _explain_steps(text, best):
    """Turn the engine steps into plain-language steps, each with its output."""
    outputs = _rerun_outputs(text, best.steps)
    steps = []
    for step, output in zip(best.steps, outputs):
        title, how = describe_step(step.plugin, step.params or {})
        if output is None:
            output = best.data
        steps.append({"title": title, "how": how, "output": preview(output)})
    return steps


def _nothing_to_decode(text, pattern):
    """Return a result when the input is already a flag or plain English, else None."""
    flag = re.search(pattern, text)
    if flag and flag.group(0) == text.strip():
        return _result(
            "unsolved",
            note="This is already a flag, so there was nothing to decode.",
        )
    if already_plain_text(text):
        return _result("unsolved", note=PLAIN_ENGLISH_NOTE)
    return None


def _search_failed(text, hash_formats, crack):
    """Explain why no decoding chain was found."""
    if is_likely_english_plaintext(text.encode("utf-8")):
        return _result("unsolved", note=PLAIN_ENGLISH_NOTE)
    note = plain_encryption_note(text)
    # Repeated 16-byte blocks are a sign of AES in ECB mode, which a hash
    # never has, so that evidence wins over the hash guess.
    if note and "repeat" in note:
        return _result("unsolved", note=note)
    if hash_formats:
        return _hash_unsolved(text, hash_formats, crack)
    if not note:
        note = "Try setting the flag format under Options, or check that the whole challenge was pasted."
    return _result("unsolved", note=note)


def _solve_chain(text, pattern, hash_formats=None, crack=None):
    """Search for a chain of decoding steps and explain the best one."""
    early_result = _nothing_to_decode(text, pattern)
    if early_result is not None:
        return early_result

    # Peel up to 10 layers; the 2000-try and 10-second limits keep it fast.
    report = run_search(text, max_depth=10, max_states=2000, time_budget=10, flag_pattern=pattern)
    results = report["results"]
    if not results or not results[0].steps:
        return _search_failed(text, hash_formats, crack)

    # An unsolved result is still shown when it is a clear short winner.
    best = results[0]
    short_winner = False
    if best.status == "UNSOLVED":
        short_winner = clear_short_winner(results)
        if not short_winner:
            return _search_failed(text, hash_formats, crack)

    steps = _explain_steps(text, best)
    if short_winner:
        result = _result("partial", full_text(best.data), steps)
        result["status_text"] = SHORT_TEXT_NOTE
        return result
    return _result(STATUS_ID[best.status], full_text(best.data), steps)


# ---- main entry point --------------------------------------------------

def _solve_hash_or_chain(text, pattern, wordlist):
    """Try a hash first when the input looks like one, then the decode search."""
    crack = None
    formats = _looks_like_digest(text)
    if formats:
        result, crack = _solve_hash(text, formats, wordlist=wordlist)
        if result is not None:
            return result
    # A hash with no matching password still goes through the search (it may
    # not be a hash). The search gets the hash details to explain a failure.
    return _solve_chain(text, pattern, hash_formats=formats, crack=crack)


def solve_for_people(text, flag_prefix=None, wordlist=None):
    """Main entry point for the simple page: solve one challenge."""
    started = time.monotonic()
    text = (text or "").strip()
    pattern = flag_pattern(flag_prefix)
    if isinstance(wordlist, str) and wordlist.strip():
        wordlist = wordlist.strip()
    else:
        wordlist = None

    if looks_like_rsa(text):
        result = _solve_rsa(text, pattern)
    else:
        result = _solve_hash_or_chain(text, pattern, wordlist)

    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return result
