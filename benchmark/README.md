# CipherMind benchmark

A labelled set of CTF-style challenges used to measure the tool honestly
(project proposal, objective 6 and Section 4.5).

## Run it

```bash
python3 benchmark/run_benchmark.py
```

This generates the challenges, runs CipherMind on each, and writes:

- `results.md` — a summary table (solve rate per category)
- `results.csv` — one row per challenge

## How a challenge counts as solved

The expected plaintext or flag must be recovered. For long English texts
a 95%+ character match counts as solved, because a substitution attack can
leave one or two letters wrong. Weak-RSA challenges are solved when the flag
is recovered; the "strong key" rows are the opposite test — success means the
tool correctly reports that it cannot break them.

## Reproducibility

Challenge generation and the substitution attack are seeded, so the numbers
are the same on every run.
