# CipherMind benchmark

A labelled set of 123 CTF-style challenges used to measure the tool honestly
(project proposal, objective 6 and Section 4.5).

## Run it

```bash
python3 benchmark/run_benchmark.py
```

This builds the challenges, runs CipherMind on each (about 45 seconds), and
writes:

- `results.md` — solve rate per category and per source, and a list of the
  unsolved challenges with the reason for each
- `results.csv` — one row per challenge: `id`, `source`, `category`, `cipher`,
  `layers`, `solved`, `rank`, `seconds`, `failure_reason`

## Where the challenges come from

| Source | File | Count | What it is |
|--------|------|------:|------------|
| `generated` | `generate_challenges.py` and the RSA and hash generators in `run_benchmark.py` | 87 | Made by a seeded random generator: flags, keys and layers are picked at random, the same way on every run. |
| `handwritten` | `handwritten_challenges.py` | 36 | A fixed set written by the project team in the style of beginner CTF challenges. It covers what the generator leaves out (Base58, Morse, HTML entities, reversed text, compressed data, longer chains) and includes chains we expected to be hard. |

Both sets were written for this project. None of the challenges is copied from
a CTF platform, so the results say how well CipherMind covers known techniques,
not how it would do in a real competition.

## How a challenge counts as solved

The expected plaintext or flag must be recovered. For long English texts
a 95%+ character match counts as solved, because a substitution attack can
leave one or two letters wrong.

Some rows are the opposite test: strong RSA keys (`rsa_strong`), real AES
output and random bytes (`not_breakable`), and hashes of random secrets
(`hash_strong`). There is nothing to find, so success
means the tool does **not** claim a verified answer.

`rank` is the position of the right answer in the result list (1 = shown
first).

## When a challenge is not solved

The runner records why the search stopped (no further candidates, state limit
or time limit), how many states it examined and what its best lead was. The
current results have no unsolved challenges.

The three that used to fail (H27, H33, H34) had a reversal, Caesar or Atbash
step between two encodings. That middle text still looks like an encoding, so
only its decoder was tried and it gave junk. The search now also tries those
keyless steps there and keeps one only when its output decodes cleanly.

A 100% score means CipherMind covers every technique in this set, not every
possible challenge. Vigenère, XOR or substitution between two encodings is
still not covered, and the set has no such challenge. See "Future work" in the main README.

## Reproducibility

Challenge generation and the substitution attack are seeded, and the
hand-written set is fixed, so the numbers are the same on every run. Only the
times change.
