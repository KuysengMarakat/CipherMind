# CipherMind — Intelligent Multi-Layer Cryptanalysis Toolkit
## Project Report (Draft)

**Student(s):** _[your name(s) and ID(s)]_
**Programme:** _[programme], Year 3_
**Supervisor:** _[supervisor]_
**Repository:** https://github.com/KuysengMarakat/CipherMind
**Date:** _[submission date]_

> Draft for review. Replace the bracketed placeholders, and adjust any wording
> you would phrase differently, before submitting. Every number here comes from
> the code and the benchmark in this repository.

---

## I. Introduction

Cryptography challenges in Capture The Flag (CTF) competitions often hide a flag
behind several transformations applied one after another — for example a string
that is hex-encoded, then Base64-encoded, then shifted with a classical cipher.
Each layer is easy to undo once it is recognised; the hard part is recognising
which layers were used and in what order. Players normally do this by trial and
error, moving data by hand between tools, which is slow and error-prone under
time pressure.

**CipherMind** is a Python command-line tool that automates this investigation.
The user pastes an unknown input, and the tool decides whether it is an encoding,
a classical cipher, a hash, a weak RSA challenge, or modern encryption, and tries
to solve it. It reports the full chain of steps it took, the parameters it found,
an honest status label, and — on request — a standalone Python script that
reproduces the result.

The project deliberately limits its claims. CipherMind cannot break correctly
implemented AES or RSA; when it meets such input it says so instead of guessing.
This honesty is treated as part of the tool's job.

## II. Objectives

1. Design a **plugin interface** so a new decoder or cipher-breaker can be added
   without changing the search engine.
2. Implement a **multi-layer search** that finds transformation chains using a
   bounded beam search with duplicate detection and time/depth limits.
3. Implement **scoring and validation** that separates readable output from
   noise and labels each result as *verified*, *partially verified* or
   *unsolved*.
4. Cover the most common CTF transformations: encodings, classical ciphers, XOR,
   and a set of RSA weakness checks.
5. **Explain every result** with the chain, the parameters, and a reproducible
   script.
6. **Measure the tool honestly** against a labelled benchmark and report the
   solve rate per category, including failures.

## III. System Design

CipherMind is organised as a small core engine surrounded by plugins. The engine
does not know how any cipher works; it only asks plugins whether they apply, runs
them, and judges the results.

```
User input
   │
   ▼
Router (core/router logic in main.py)
   ├─ looks like RSA (n, e, c)? ─────► RSA weakness checks (modern/rsa_solver.py)
   ├─ bcrypt / Argon2 hash? ─────────► dictionary audit
   ├─ hex of hash length?
   │     ├─ decodes to text → treat as data
   │     └─ random bytes    → dictionary audit
   ▼
Multi-layer search (core/search.py)
   ├─ input analysis (input_intelligence/)
   ├─ candidate generation (candidates/)
   ├─ plugins (plugins/: encodings, classical, attacks)
   ├─ scoring (scoring/: words, quadgrams, entropy, printable ratio)
   └─ validation + labels (validation/status.py)
   ▼
If unsolved and data looks random → modern-encryption hint (AES/ECB)
   ▼
Result + status + optional solve script (reporting/solve_script.py)
```

**Plugin interface.** Every plugin implements `detect(state)` (a cheap
confidence that it applies), `apply(state)` (produce the next data), a `cost`,
and `explain()`. Adding a cipher means writing one class.

**Search.** Solving is modelled as a search over states, where a state is a piece
of data plus the chain of steps that produced it. A bounded beam search keeps the
most promising states at each depth, discards duplicates (by hash), and stops
when it finds a verified result, finds readable English, or runs out of its time
or state budget.

**Scoring.** Each candidate is scored by printable ratio (20%), English word
match (30%) and English quadgram fitness (50%), plus an entropy measurement. A
dedicated rule treats single letters and rare two-letter “words” strictly, so
that leetspeak flags such as `PGS{y4l3e5_0s_p0q3}` are not mistaken for English.

## IV. Implementation

The tool is written in Python 3.10+ using the standard library for the
cryptanalysis, and the `cryptography` package for the modern-crypto toolbox. The
codebase has 104 Python modules.

Key components:

- **Encodings** (`plugins/`, `decoders/`): Base64, Base32, Base58, Base85, hex,
  binary, octal, decimal, URL, HTML entities, Morse.
- **Classical ciphers** (`classical/`): Caesar/ROT13, Atbash, Affine (brute
  force over the small key spaces, scored by n-grams); Vigenère (Kasiski
  examination and index of coincidence to estimate key length, then quadgram
  hill climbing to refine the key); simple substitution (frequency seed then
  hill climbing with seeded restarts); single-byte and repeating-key XOR.
- **RSA weakness checks** (`modern/rsa_checks.py`, `modern/rsa_solver.py`): the
  tool reads `n`, `e`, `c` from pasted text and runs small-exponent root, Fermat
  factorisation and shared-factor GCD. Each recovered message is **proved** by
  re-encryption (mᵉ mod n must equal c). If the recovered message is itself
  encoded, it is fed back into the search.
- **AES usage check** (`modern/aes_checks.py`, `modern/encryption_hint.py`):
  detects repeated 16-byte blocks (an ECB warning) and explains that correct AES
  cannot be decrypted without the key.
- **Status labels** (`validation/status.py`): *verified* requires a flag-pattern
  match **and** a successful re-run of the whole chain from the original input.
- **Solve script** (`reporting/solve_script.py`): generates a standalone,
  standard-library Python script for the solution.

**Example.** Given the 56-character input
`5545645465336b3062444e6c4e563877633139774d48457a66513d3d`, CipherMind reports:

```
#1  Hexadecimal -> Base64 -> Caesar (Shift 13)
Result  : CTF{l4y3r5_0f_c0d3}
STATUS  : VERIFIED
```

## V. Testing and Results

### Unit tests

The project has **181 unit tests** (`python3 -m unittest discover -s tests`),
covering encodings (round-trip), ciphers (known-key), scoring, the search engine,
status labels, solve-script generation, the RSA checks, and the AES hint. All
pass (3 are skipped when the optional `bcrypt`/`argon2` packages are absent).

### Benchmark

A labelled benchmark (`benchmark/`) generates CTF-style challenges, runs
CipherMind on each, and records the solve rate per category. Generation is seeded
so the results are reproducible.

| Category | Solved | Total | Solve rate |
|----------|-------:|------:|-----------:|
| Encodings | 32 | 32 | 100% |
| Classical ciphers | 21 | 21 | 100% |
| Multi-layer chains | 12 | 12 | 100% |
| Weak RSA | 9 | 9 | 100% |
| Strong RSA (correctly refused) | 2 | 2 | 100% |
| **Overall** | **76** | **76** | **100%** |

A challenge counts as solved when the expected plaintext or flag is recovered
(for long English texts, a 95%+ character match). The “strong RSA” row is the
opposite test: success means the tool correctly reports that it cannot break a
properly generated key.

**How the benchmark improved.** An earlier run solved 71 of 76 (93.4%). The five
failures were all classical: three repeating-key XOR and two substitution
challenges. XOR key bytes were chosen per column from letter statistics only, so a
byte one bit off (which turns letters into symbols, or swaps their case) could win.
Key bytes are now scored by English character frequency including the space,
prefer lowercase, and are then refined on the whole text; on a tie the shorter key
wins. Substitution now uses more random restarts. All 76 are now solved. These
challenges are generated by the project itself, so 100% here does not mean every
real CTF challenge will be solved.

**Every algorithm on short input.** A separate test (`tests/test_every_algorithm.py`)
runs each of the 18 encodings and ciphers on a single word, a flag and a sentence,
through the same path as the web page. It found that short answers such as "Hello"
were hidden (too short for the English test) and that tiny junk outputs could
score as perfect English; both were fixed.

**Known limits.** A very short text XOR-encrypted with an unknown multi-byte key
(for example a 5-letter word) cannot be solved, because many keys give readable
letters. A classical cipher hidden between two encodings can be missed when the
middle layer also looks like valid Base64. Correctly used AES and properly
generated RSA cannot be broken, and the tool says so.

## VI. Conclusion

CipherMind meets its core objectives: a plugin-based engine, a bounded
multi-layer search, honest status labels, coverage of encodings, classical
ciphers and common RSA weaknesses, reproducible solve scripts, and a labelled
benchmark that measures the tool openly. On that benchmark it solves all 76
challenges and correctly refuses the strong-RSA ones it cannot break.

The work is deliberately bounded. CipherMind does not break secure cryptography,
it does not solve every CTF challenge, and it reports unsolved cases openly.

**Future work.** Add the remaining RSA attacks from the proposal (Wiener, Håstad
broadcast, common modulus, small-factor search); handle a cipher hidden between
two encodings; and extend the benchmark with published educational challenges
(picoCTF, CryptoHack) so results are not limited to self-generated challenges.

---

### Appendix: how to run

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt

python3 main.py                      # paste a challenge
python3 main.py challenge.txt        # read from a file (needed for RSA)
python3 -m unittest discover -s tests
python3 benchmark/run_benchmark.py   # reproduce the results table
```
