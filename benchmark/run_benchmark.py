"""
Run CipherMind against the generated benchmark and report the solve rate.

A challenge counts as SOLVED when the expected plaintext is recovered.
For long English texts a >=95% character match counts as solved, because
substitution attacks can leave one or two letters wrong.

Usage:
    python3 benchmark/run_benchmark.py
Writes benchmark/results.md and benchmark/results.csv.
"""

import csv
import os
import random
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark.generate_challenges import generate
from core.search import run_search
from modern.rsa_solver import solve_rsa

HERE = os.path.dirname(os.path.abspath(__file__))


def char_match(a, b):
    """Fraction of characters that match, comparing the shorter length."""
    if not a or not b:
        return 0.0
    length = min(len(a), len(b))
    same = sum(x == y for x, y in zip(a[:length], b[:length]))
    return same / max(len(a), len(b))


def solved_by_search(challenge):
    """Return (solved, recovered_text, seconds) for a search challenge."""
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

    for item in report["results"]:
        if item.text is None:
            continue
        if expected.startswith("CTF{"):
            if expected in item.text:
                return True, item.text, elapsed
        elif char_match(item.text, expected) >= 0.95:
            return True, item.text, elapsed
    best = report["results"][0].text if report["results"] else ""
    return False, best, elapsed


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
    start = time.monotonic()
    report = solve_rsa(text)
    elapsed = time.monotonic() - start
    recovered = [r["plaintext"] for r in report if r["plaintext"]]
    if expected is None:
        return (len(recovered) == 0), "", elapsed  # strong key: success = not solved
    for message in recovered:
        if expected.encode() == message:
            return True, expected, elapsed
    return False, "", elapsed


def main():
    rows = []
    per_category = defaultdict(lambda: [0, 0, 0.0])  # solved, total, time

    for ch in generate():
        solved, recovered, secs = solved_by_search(ch)
        per_category[ch["category"]][0] += int(solved)
        per_category[ch["category"]][1] += 1
        per_category[ch["category"]][2] += secs
        rows.append([ch["id"], ch["category"], ch["cipher"], ch["layers"],
                     "yes" if solved else "no", f"{secs:.2f}"])

    rsa_id = 1000
    for weakness, text, expected in make_rsa_challenges():
        solved, _, secs = solved_by_rsa(text, expected)
        label = "rsa_strong" if expected is None else "rsa"
        per_category[label][0] += int(solved)
        per_category[label][1] += 1
        per_category[label][2] += secs
        rows.append([rsa_id, label, weakness, "-", "yes" if solved else "no", f"{secs:.2f}"])
        rsa_id += 1

    # Write per-challenge CSV.
    with open(os.path.join(HERE, "results.csv"), "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "category", "cipher", "layers", "solved", "seconds"])
        writer.writerows(rows)

    # Write a Markdown summary table.
    total_solved = sum(v[0] for v in per_category.values())
    total = sum(v[1] for v in per_category.values())
    lines = [
        "# CipherMind benchmark results",
        "",
        f"Challenges: {total}.  Solved: {total_solved} "
        f"({100 * total_solved / total:.1f}%).",
        "",
        "| Category | Solved | Total | Solve rate | Avg time (s) |",
        "|----------|-------:|------:|-----------:|-------------:|",
    ]
    for category in sorted(per_category):
        solved, count, secs = per_category[category]
        note = " (success = correctly NOT solved)" if category == "rsa_strong" else ""
        lines.append(
            f"| {category}{note} | {solved} | {count} | "
            f"{100 * solved / count:.0f}% | {secs / count:.2f} |"
        )
    lines.append("")
    lines.append("Success = the expected plaintext or flag was recovered. For long "
                 "English texts a 95%+ character match counts as solved.")
    with open(os.path.join(HERE, "results.md"), "w") as handle:
        handle.write("\n".join(lines) + "\n")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
