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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark.generate_challenges import generate
from benchmark.handwritten_challenges import handwritten
from core.search import run_search
from modern.rsa_solver import solve_rsa
from validation.status import VERIFIED

HERE = os.path.dirname(os.path.abspath(__file__))


def char_match(a, b):
    """Fraction of characters that match, comparing the shorter length."""
    if not a or not b:
        return 0.0
    length = min(len(a), len(b))
    same = sum(x == y for x, y in zip(a[:length], b[:length]))
    return same / max(len(a), len(b))


def chain_text(item):
    """The steps of one result as text, for example "Hex -> Base64"."""
    return " -> ".join(step.plugin for step in item.steps) or "no steps"


def solved_by_search(challenge):
    """Run the search on one challenge.

    Returns (solved, rank, seconds, failure_reason).
    rank is the position of the right answer in the result list (1 = shown
    first); it is 0 when the answer was not found.
    """
    start = time.monotonic()
    report = run_search(
        challenge["ciphertext"],
        max_depth=4,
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

    for rank, item in enumerate(results, start=1):
        if item.text is None:
            continue
        if expected.startswith("CTF{"):
            if expected in item.text:
                return True, rank, elapsed, ""
        elif char_match(item.text, expected) >= 0.95:
            return True, rank, elapsed, ""

    # Not solved: say why the search stopped and what its best lead was.
    reason = (f"answer not found; search stopped: {report['stopped_reason']} "
              f"after {report['states_examined']} states")
    if results:
        reason += f"; best lead: {chain_text(results[0])}"
    return False, 0, elapsed, reason


def make_rsa_challenges(seed=7):
    """Generate weak-RSA challenges (one per known weakness)."""
    rng = random.Random(seed)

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
        for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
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

    def prime(bits):
        x = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        while not is_prime(x):
            x += 2
        return x

    def next_prime(x):
        x |= 1
        while not is_prime(x):
            x += 2
        return x

    challenges = []
    flag = "CTF{weak_rsa_key}"
    m = int.from_bytes(flag.encode(), "big")

    # small exponent
    for _ in range(3):
        n = prime(1024) * prime(1024)
        challenges.append(("small_e", f"n={n}\ne=3\nc={pow(m, 3, n)}", flag))
    # close primes
    for _ in range(3):
        p = prime(1024)
        q = next_prime(p + 2 ** 300)
        n = p * q
        challenges.append(("close_primes", f"n={n}\ne=65537\nc={pow(m, 65537, n)}", flag))
    # shared prime
    for _ in range(3):
        p = prime(1024)
        n1, n2 = p * prime(1024), p * prime(1024)
        text = (f"n1={n1}\nn2={n2}\ne=65537\n"
                f"c1={pow(m, 65537, n1)}\nc2={pow(m, 65537, n2)}")
        challenges.append(("shared_prime", text, flag))
    # strong key (should NOT be solved)
    for _ in range(2):
        n = prime(1024) * prime(1024)
        challenges.append(("strong_key", f"n={n}\ne=65537\nc={pow(m, 65537, n)}", None))
    return challenges


def solved_by_rsa(text, expected):
    """Run the RSA checks. Returns (solved, seconds, failure_reason)."""
    start = time.monotonic()
    report = solve_rsa(text)
    elapsed = time.monotonic() - start
    recovered = [r["plaintext"] for r in report if r["plaintext"]]
    if expected is None:
        # Strong key: success = not solved.
        if recovered:
            return False, elapsed, "a strong key was reported as broken"
        return True, elapsed, ""
    for message in recovered:
        if expected.encode() == message:
            return True, elapsed, ""
    return False, elapsed, "no RSA weakness check recovered the message"


def make_hash_challenges(seed=11):
    """Hash challenges: (algorithm, digest, expected password or None).

    The passwords come from the tool's built-in lists in different ways (a
    common password, a capitalised word with a suffix, a dictionary word,
    leetspeak), so each part of the guessing is measured. Hashes of random
    secrets are the negative test: no guess can match them, so success
    means the tool does NOT claim an answer.
    """
    from modern.hash_cracking import md4

    makers = {
        "MD5": lambda s: hashlib.md5(s.encode()).hexdigest(),
        "SHA-1": lambda s: hashlib.sha1(s.encode()).hexdigest(),
        "SHA-224": lambda s: hashlib.sha224(s.encode()).hexdigest(),
        "SHA-256": lambda s: hashlib.sha256(s.encode()).hexdigest(),
        "SHA-384": lambda s: hashlib.sha384(s.encode()).hexdigest(),
        "SHA-512": lambda s: hashlib.sha512(s.encode()).hexdigest(),
        "NTLM": lambda s: md4(s.encode("utf-16le")).hex(),
    }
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
    challenges = [(name, makers[name](word), word) for name, word in crackable]

    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for name in ("MD5", "SHA-256", "SHA-512"):
        secret = "".join(rng.choice(alphabet) for _ in range(20))
        challenges.append((name, makers[name](secret), None))
    return challenges


def solved_by_hash(digest, expected):
    """Run a hash through the web page's solver. Returns (solved, seconds, reason)."""
    from backend.simple_api import solve_for_people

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


def run_all():
    """Run every challenge. Returns one dict per challenge."""
    rows = []

    for ch in generate() + handwritten():
        solved, rank, secs, reason = solved_by_search(ch)
        rows.append({
            "id": ch["id"], "source": ch["source"], "category": ch["category"],
            "cipher": ch["cipher"], "layers": ch["layers"],
            "solved": solved, "rank": rank or "-", "seconds": secs,
            "failure_reason": reason,
        })

    for number, (weakness, text, expected) in enumerate(make_rsa_challenges(), start=1):
        solved, secs, reason = solved_by_rsa(text, expected)
        rows.append({
            "id": f"R{number:02d}", "source": "generated",
            "category": "rsa_strong" if expected is None else "rsa",
            "cipher": weakness, "layers": "-",
            "solved": solved, "rank": "-", "seconds": secs,
            "failure_reason": reason,
        })

    for number, (algorithm, digest, expected) in enumerate(make_hash_challenges(), start=1):
        solved, secs, reason = solved_by_hash(digest, expected)
        rows.append({
            "id": f"X{number:02d}", "source": "generated",
            "category": "hash_strong" if expected is None else "hash",
            "cipher": algorithm, "layers": "-",
            "solved": solved, "rank": "-", "seconds": secs,
            "failure_reason": reason,
        })
    return rows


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


# Categories where there is nothing to find.
NEGATIVE = ("rsa_strong", "not_breakable", "hash_strong")


def main():
    rows = run_all()

    # Write per-challenge CSV.
    columns = ["id", "source", "category", "cipher", "layers", "solved",
               "rank", "seconds", "failure_reason"]
    with open(os.path.join(HERE, "results.csv"), "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for row in rows:
            shown = dict(row, solved="yes" if row["solved"] else "no",
                         seconds=f"{row['seconds']:.2f}")
            writer.writerow([shown[name] for name in columns])

    # Write a Markdown summary.
    total = len(rows)
    total_solved = sum(row["solved"] for row in rows)
    ranked = [row for row in rows if row["rank"] != "-"]
    first = sum(row["rank"] == 1 for row in ranked)
    failed = [row for row in rows if not row["solved"]]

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
    if failed:
        lines += ["| ID | Cipher | Why it was not solved |",
                  "|----|--------|-----------------------|"]
        for row in failed:
            lines.append(f"| {row['id']} | {row['cipher']} | {row['failure_reason']} |")
    else:
        lines.append("None.")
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
    with open(os.path.join(HERE, "results.md"), "w") as handle:
        handle.write("\n".join(lines) + "\n")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
