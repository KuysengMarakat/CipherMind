"""
Run CipherMind against the benchmark and report the solve rate.

Two challenge sets are used:
  - generated    seeded random challenges (generate_challenges.py)
  - handwritten  fixed challenges written by the team (handwritten_challenges.py)

A challenge counts as SOLVED when the expected plaintext is recovered.
For long English texts a >=95% character match counts as solved, because
substitution attacks can leave one or two letters wrong. Challenges with no
expected answer (strong keys, random bytes, hashes of random secrets) are the
opposite test: success means the tool does NOT claim a verified answer.

Weak-RSA and hash challenges are generated here (make_rsa_challenges,
make_hash_challenges). Hashes go through the same solver as the web page.

Usage:
    python3 benchmark/run_benchmark.py
Writes benchmark/results.md and benchmark/results.csv.
"""

import csv
import hashlib
import os
import random
import sys
import time
from collections import defaultdict

# Allow running this file directly from the benchmark/ folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.simple_api import solve_for_people
from benchmark.generate_challenges import generate
from benchmark.handwritten_challenges import handwritten
from core.search import run_search
from modern.hash_cracking import md4
from modern.rsa_solver import solve_rsa
from validation.status import VERIFIED

HERE = os.path.dirname(os.path.abspath(__file__))

# Categories where there is nothing to find.
NEGATIVE = ("rsa_strong", "not_breakable", "hash_strong")

CSV_COLUMNS = ["id", "source", "category", "cipher", "layers", "solved",
               "rank", "seconds", "failure_reason"]

# Used by the Miller-Rabin prime test below.
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
MILLER_RABIN_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

# hashlib names for the hash algorithms in the benchmark (NTLM is separate).
HASHLIB_NAMES = {
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-224": "sha224",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
}


# ======================================
# 1. SEARCH CHALLENGES
# ======================================

def char_match(found, expected):
    """Share of positions where both texts have the same character.

    It is divided by the longer length, so missing text counts as wrong.
    """
    if not found or not expected:
        return 0.0
    same = 0
    for found_char, expected_char in zip(found, expected):
        if found_char == expected_char:
            same += 1
    return same / max(len(found), len(expected))


def chain_text(item):
    """The steps of one result as text, for example "Hex -> Base64"."""
    text = " -> ".join(step.plugin for step in item.steps)
    if not text:
        return "no steps"
    return text


def answer_rank(results, expected):
    """Return the position of the first result with the answer (1 = first), or 0."""
    for rank, item in enumerate(results, start=1):
        if item.text is None:
            continue
        if expected.startswith("CTF{"):
            # A flag must appear in full.
            if expected in item.text:
                return rank
        elif char_match(item.text, expected) >= 0.95:
            return rank
    return 0


def solved_by_search(challenge):
    """Run the search on one challenge.

    Returns (solved, rank, seconds, failure_reason).
    rank is the position of the right answer in the result list (1 = shown
    first); it is 0 when the answer was not found.
    """
    start = time.monotonic()
    report = run_search(
        challenge["ciphertext"],
        max_depth=10,
        beam_width=5,
        max_states=2000,
        time_budget=10,
        flag_pattern=r"CTF\{[^}]+\}",
    )
    elapsed = time.monotonic() - start
    expected = challenge["expected"]
    results = report["results"]

    # Negative test: there is nothing to find, so no result may be VERIFIED.
    if expected is None:
        for item in results:
            if item.status == VERIFIED:
                return False, 0, elapsed, f"false VERIFIED answer: {item.text!r}"
        return True, 0, elapsed, ""

    rank = answer_rank(results, expected)
    if rank > 0:
        return True, rank, elapsed, ""

    # Not solved: say why the search stopped and what its best lead was.
    reason = (f"answer not found; search stopped: {report['stopped_reason']} "
              f"after {report['states_examined']} states")
    if results:
        reason += f"; best lead: {chain_text(results[0])}"
    return False, 0, elapsed, reason


# ======================================
# 2. WEAK RSA CHALLENGES
# ======================================

def is_prime(number):
    """Miller-Rabin prime test with fixed bases."""
    if number < 2:
        return False
    for small_prime in SMALL_PRIMES:
        if number % small_prime == 0:
            return number == small_prime

    # Write number - 1 as odd_part * 2**power.
    odd_part = number - 1
    power = 0
    while odd_part % 2 == 0:
        odd_part //= 2
        power += 1

    for base in MILLER_RABIN_BASES:
        if not passes_miller_rabin(number, base, odd_part, power):
            return False
    return True


def passes_miller_rabin(number, base, odd_part, power):
    """One Miller-Rabin round. False means number is surely not prime."""
    value = pow(base, odd_part, number)
    if value in (1, number - 1):
        return True
    for _ in range(power - 1):
        value = pow(value, 2, number)
        if value == number - 1:
            return True
    return False


def random_prime(rng, bits):
    """Return a random prime with exactly this many bits."""
    # Set the top bit (full size) and the lowest bit (odd).
    candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
    while not is_prime(candidate):
        candidate += 2
    return candidate


def next_prime(number):
    """Return the first odd prime at or above number."""
    candidate = number | 1
    while not is_prime(candidate):
        candidate += 2
    return candidate


def make_rsa_challenges(seed=7):
    """Generate weak-RSA challenges (one per known weakness).

    Each challenge is (weakness, text, expected flag or None).
    """
    rng = random.Random(seed)
    flag = "CTF{weak_rsa_key}"
    message = int.from_bytes(flag.encode(), "big")
    challenges = []

    # Small exponent: e = 3 and a short message, so m^3 is smaller than n.
    for _ in range(3):
        modulus = random_prime(rng, 1024) * random_prime(rng, 1024)
        text = f"n={modulus}\ne=3\nc={pow(message, 3, modulus)}"
        challenges.append(("small_e", text, flag))

    # Close primes: q is just above p, so Fermat factoring finds them.
    for _ in range(3):
        prime_p = random_prime(rng, 1024)
        prime_q = next_prime(prime_p + 2 ** 300)
        modulus = prime_p * prime_q
        text = f"n={modulus}\ne=65537\nc={pow(message, 65537, modulus)}"
        challenges.append(("close_primes", text, flag))

    # Shared prime: two moduli with one prime in common (found with gcd).
    for _ in range(3):
        shared = random_prime(rng, 1024)
        modulus1 = shared * random_prime(rng, 1024)
        modulus2 = shared * random_prime(rng, 1024)
        text = (f"n1={modulus1}\nn2={modulus2}\ne=65537\n"
                f"c1={pow(message, 65537, modulus1)}\nc2={pow(message, 65537, modulus2)}")
        challenges.append(("shared_prime", text, flag))

    # Strong key: should NOT be solved.
    for _ in range(2):
        modulus = random_prime(rng, 1024) * random_prime(rng, 1024)
        text = f"n={modulus}\ne=65537\nc={pow(message, 65537, modulus)}"
        challenges.append(("strong_key", text, None))

    return challenges


def solved_by_rsa(text, expected):
    """Run the RSA checks. Returns (solved, seconds, failure_reason)."""
    start = time.monotonic()
    report = solve_rsa(text)
    elapsed = time.monotonic() - start
    recovered = [result["plaintext"] for result in report if result["plaintext"]]
    if expected is None:
        # Strong key: success = not solved.
        if recovered:
            return False, elapsed, "a strong key was reported as broken"
        return True, elapsed, ""
    for message in recovered:
        if expected.encode() == message:
            return True, elapsed, ""
    return False, elapsed, "no RSA weakness check recovered the message"


# ======================================
# 3. HASH CHALLENGES
# ======================================

def hash_hex(algorithm, text):
    """Hash the text with the named algorithm and return the hex digest."""
    if algorithm == "NTLM":
        # NTLM is MD4 of the UTF-16LE text. hashlib often has no MD4,
        # so the project's own md4() is used.
        return md4(text.encode("utf-16le")).hex()
    return hashlib.new(HASHLIB_NAMES[algorithm], text.encode()).hexdigest()


def make_hash_challenges(seed=11):
    """Hash challenges: (algorithm, digest, expected password or None).

    The passwords test different parts of the guessing. Hashes of random
    secrets are the negative test: no guess can match them, so success
    means the tool does NOT claim an answer.
    """
    crackable = [
        ("MD5", "letmein"),         # common password
        ("SHA-1", "dragon"),        # common password
        ("SHA-224", "computer"),    # common password
        ("SHA-256", "Welcome123"),  # capitalised + suffix
        ("SHA-384", "Secret!"),     # capitalised + symbol
        ("SHA-512", "sunflower"),   # bundled English dictionary
        ("NTLM", "monkey"),         # Windows NTLM
        ("SHA-256", "p@ssw0rd"),    # leetspeak
    ]
    challenges = []
    for algorithm, password in crackable:
        challenges.append((algorithm, hash_hex(algorithm, password), password))

    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for algorithm in ("MD5", "SHA-256", "SHA-512"):
        secret = "".join(rng.choice(alphabet) for _ in range(20))
        challenges.append((algorithm, hash_hex(algorithm, secret), None))
    return challenges


def solved_by_hash(digest, expected):
    """Run a hash through the web page's solver. Returns (solved, seconds, reason)."""
    start = time.monotonic()
    result = solve_for_people(digest)
    elapsed = time.monotonic() - start
    if expected is None:
        # Random secret: success = no answer is claimed.
        if result["answer"] is not None:
            return False, elapsed, f"claimed an answer for a random secret: {result['answer']!r}"
        return True, elapsed, ""
    if result["status"] == "verified" and result["answer"] == expected:
        return True, elapsed, ""
    return False, elapsed, f"password not recovered (status: {result['status']})"


# ======================================
# 4. RUN EVERYTHING
# ======================================

def search_rows():
    """Run the generated and handwritten challenges. One dict per challenge."""
    rows = []
    for challenge in generate() + handwritten():
        solved, rank, seconds, reason = solved_by_search(challenge)
        # Rank 0 means "not found"; the report shows it as "-".
        if rank == 0:
            rank = "-"
        rows.append({
            "id": challenge["id"], "source": challenge["source"],
            "category": challenge["category"], "cipher": challenge["cipher"],
            "layers": challenge["layers"], "solved": solved, "rank": rank,
            "seconds": seconds, "failure_reason": reason,
        })
    return rows


def rsa_rows():
    """Run the weak-RSA challenges. One dict per challenge."""
    rows = []
    challenges = make_rsa_challenges()
    for number, (weakness, text, expected) in enumerate(challenges, start=1):
        solved, seconds, reason = solved_by_rsa(text, expected)
        category = "rsa_strong" if expected is None else "rsa"
        rows.append({
            "id": f"R{number:02d}", "source": "generated",
            "category": category, "cipher": weakness, "layers": "-",
            "solved": solved, "rank": "-", "seconds": seconds,
            "failure_reason": reason,
        })
    return rows


def hash_rows():
    """Run the hash challenges. One dict per challenge."""
    rows = []
    challenges = make_hash_challenges()
    for number, (algorithm, digest, expected) in enumerate(challenges, start=1):
        solved, seconds, reason = solved_by_hash(digest, expected)
        category = "hash_strong" if expected is None else "hash"
        rows.append({
            "id": f"X{number:02d}", "source": "generated",
            "category": category, "cipher": algorithm, "layers": "-",
            "solved": solved, "rank": "-", "seconds": seconds,
            "failure_reason": reason,
        })
    return rows


def run_all():
    """Run every challenge. Returns one dict per challenge."""
    rows = []
    rows += search_rows()
    rows += rsa_rows()
    rows += hash_rows()
    return rows


# ======================================
# 5. WRITE THE RESULTS
# ======================================

def summary_table(rows, column, title):
    """A Markdown table of the solve rate, grouped by one column."""
    groups = defaultdict(list)
    for row in rows:
        groups[row[column]].append(row)
    lines = [
        f"| {title} | Solved | Total | Solve rate | Avg time (s) |",
        "|----------|-------:|------:|-----------:|-------------:|",
    ]
    for name in sorted(groups):
        group = groups[name]
        solved = sum(row["solved"] for row in group)
        seconds = sum(row["seconds"] for row in group) / len(group)
        note = " (success = correctly NOT solved)" if name in NEGATIVE else ""
        lines.append(
            f"| {name}{note} | {solved} | {len(group)} | "
            f"{100 * solved / len(group):.0f}% | {seconds:.2f} |"
        )
    return lines


def unsolved_lines(rows):
    """Markdown lines that list every unsolved challenge and why."""
    failed = [row for row in rows if not row["solved"]]
    if not failed:
        return ["None."]
    lines = ["| ID | Cipher | Why it was not solved |",
             "|----|--------|-----------------------|"]
    for row in failed:
        lines.append(f"| {row['id']} | {row['cipher']} | {row['failure_reason']} |")
    return lines


def report_lines(rows):
    """The whole Markdown report, as a list of lines."""
    total = len(rows)
    total_solved = sum(row["solved"] for row in rows)
    ranked = [row for row in rows if row["rank"] != "-"]
    first = sum(row["rank"] == 1 for row in ranked)

    lines = [
        "# CipherMind benchmark results",
        "",
        f"Challenges: {total}.  Solved: {total_solved} "
        f"({100 * total_solved / total:.1f}%).",
        "",
        "## By category",
        "",
    ]
    lines += summary_table(rows, "category", "Category")
    lines += ["", "## By source", ""]
    lines += summary_table(rows, "source", "Source")
    lines += [
        "",
        "`generated` challenges are made by a seeded random generator. "
        "`handwritten` challenges are a fixed set written by the project team.",
        "",
        "## Unsolved challenges",
        "",
    ]
    lines += unsolved_lines(rows)
    lines += [
        "",
        "## Notes",
        "",
        "Success = the expected plaintext or flag was recovered. For long "
        "English texts a 95%+ character match counts as solved.",
        "",
        f"In {first} of the {len(ranked)} solved search challenges the right "
        "answer was the first result shown.",
    ]
    return lines


def write_csv(rows, path):
    """Write one CSV line per challenge."""
    with open(path, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_COLUMNS)
        for row in rows:
            shown = dict(row)
            shown["solved"] = "yes" if row["solved"] else "no"
            shown["seconds"] = f"{row['seconds']:.2f}"
            writer.writerow([shown[name] for name in CSV_COLUMNS])


def main():
    """Run the benchmark, write results.csv and results.md, print the report."""
    rows = run_all()

    write_csv(rows, os.path.join(HERE, "results.csv"))

    lines = report_lines(rows)
    with open(os.path.join(HERE, "results.md"), "w") as handle:
        handle.write("\n".join(lines) + "\n")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
