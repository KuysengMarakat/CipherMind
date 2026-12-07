---
title: "CipherMind"
subtitle: "Intelligent Multi-Layer Cryptanalysis Toolkit"
report: "Final Project Report"
institution: "Cambodia Academy of Digital Technology"
category: "Cybersecurity / Cryptography / CTF Tool Development"
members:
  - "[Student name, ID]"
  - "[Student name, ID]"
  - "[Student name, ID]"
programme: "[Bachelor's programme name], Year 3"
supervisor: "[Supervisor name and title]"
academic_year: "2026–2027"
date: "[DD December 2026]"
repository: "https://github.com/KuysengMarakat/CipherMind"
version: "v1.0-final"
---

# Abstract {.unnumbered}

Cryptography challenges in Capture The Flag (CTF) competitions often hide a flag
behind several transformations applied one after another, such as hexadecimal,
then Base64, then a Caesar shift. Each layer is easy to undo once it has been
recognised. The hard part is working out which layers were used and in what
order. CipherMind is a Python tool that automates this. The user pastes an
unknown input, and CipherMind decides whether it is an encoding, a classical
cipher, XOR, a password hash, a weak RSA challenge or modern encryption. It then
searches for the chain of steps that recovers the plaintext, explains each step
and labels the result honestly as *verified*, *partially verified* or *unsolved*.
CipherMind can be used from the command line and from a web page. On a
benchmark of 112 labelled challenges it solves 109 (97.3%). This includes
correctly refusing the four inputs it should not break: two strong RSA keys, one
AES ciphertext and one block of random bytes. The three failures are multi-layer
chains and are explained in the report. The project is covered by 208 unit
tests. CipherMind never pretends to break
properly generated AES or RSA. When it meets such input, it says so.

# I. Introduction / Background

## 1.1 Background

A CTF is a security competition in which teams solve technical challenges to
recover a secret string, the *flag*, usually written in a fixed format such as
`picoCTF{...}`. Competitions are listed and ranked on CTFtime [1], and
education-focused platforms such as picoCTF [2] and CryptoHack [3] publish
cryptography exercises for learners. Cryptography is one of the standard
challenge categories.

Many beginner and intermediate challenges are *layered*: the flag is encoded or
enciphered several times in a row. For example, the input

```
5545645465336b3062444e6c4e563877633139774d48457a66513d3d
```

is the flag `CTF{l4y3r5_0f_c0d3}` after ROT13, then Base64, then hexadecimal.
Players normally peel such layers by hand, copying data between tools such as
CyberChef [4] and trying operations until readable text appears. This is slow,
easy to get wrong under time pressure, and teaches little about why each step
was chosen.

## 1.2 Problem statement

Existing tools help, but each covers only part of the problem. CyberChef's
*Magic* operation detects encodings but does not break keyed classical ciphers.
Ciphey [5] decodes many formats automatically but does not explain its search in
detail and does not handle RSA. RsaCtfTool [6] attacks RSA but does nothing
else. None of them give a learner one place to paste *any* challenge and get
back the answer, every step in order and a clear statement of how far the answer
can be trusted.

## 1.3 Objectives

1. Design a **plugin interface** so a new decoder or cipher-breaker can be added
   without changing the search engine.
2. Implement a **multi-layer search** that finds chains of transformations with a
   bounded beam search, duplicate detection and time, depth and state limits.
3. Implement **scoring and validation** that separates readable output from
   noise and labels each result *verified*, *partially verified* or *unsolved*.
4. Cover the most common CTF transformations: encodings, classical ciphers, XOR,
   password hashes and common RSA weaknesses.
5. **Explain every result** with the chain of steps, the keys found and an
   optional standalone solve script.
6. Provide **two ways to use it**: a command line and a web page.
7. **Measure the tool honestly** with unit tests and a labelled benchmark,
   reporting failures as well as successes.

## 1.4 Scope and honesty

CipherMind is an educational tool for CTF practice. It is designed to recover
data that was *weakly* protected: encodings, historical ciphers, XOR with a
short key, and RSA keys generated with known mistakes. Correctly used AES and
properly generated RSA are secure [7], [8], and CipherMind does not claim to
break them. When it meets such input, it explains what it found (for example,
repeated AES blocks) and why it cannot go further. This honesty is treated as a
feature: a wrong answer presented confidently is worse than no answer.

# II. System Design / Architecture

## 2.1 Architecture overview

CipherMind is organised as a small core engine surrounded by plugins and two
user interfaces (Figure 1). Both interfaces call the same Python engine, so
a challenge gives the same answer everywhere. The engine itself does not know how
any cipher works. It asks plugins whether they apply, runs them, and judges the
results.

![Figure 1. CipherMind architecture. Both interfaces share one engine; the input router sends each input to the right solver.](images/architecture.svg)

The main parts are:

| Part | Folder | Responsibility |
|---|---|---|
| Command line | `main.py` | Reads pasted input or a file, routes it, prints the report |
| Web server | `backend/` | Local server for the web page (standard library only) |
| Web page | `webapp/` | Paste, press Solve, read the answer and steps in plain words |
| Search engine | `core/` | Bounded beam search over chains of plugins |
| Input analysis | `input_intelligence/`, `candidates/` | Recognise the input format and pick suitable plugins |
| Plugins | `plugins/`, `classical/`, `decoders/` | Encodings, classical ciphers, XOR and automatic attacks |
| Scoring | `scoring/` | Printable ratio, English words, quadgrams, entropy |
| Validation | `validation/` | Flag check, chain re-run, status labels |
| Modern crypto | `modern/` | RSA weakness checks, hash audit, AES checks, toolbox |
| Maths helpers | `maths/` | Extended GCD, modular inverse, Chinese remainder theorem, integer roots |
| Reporting | `reporting/` | Standalone solve-script generator |
| Evaluation | `tests/`, `benchmark/` | Unit tests and the labelled benchmark |

## 2.2 Input routing

Before searching, CipherMind decides what kind of input it has (Figure 2). RSA
challenges are recognised by their named numbers (`n`, `e`, `c`). A hexadecimal
string of a hash length (for example 64 characters for SHA-256) is treated as a
hash only when its bytes are *not* readable text, so hex-encoded flags are not
mistaken for hashes. Everything else goes to the multi-layer search. If the
search finds nothing convincing and the data looks random, CipherMind checks for
signs of modern encryption and explains the result instead of guessing.

![Figure 2. How an input is routed. Every path ends in a report with a status label.](images/routing.svg){width=82%}

## 2.3 Multi-layer search

Solving a layered challenge is modelled as a search problem [9]. A *state* is a
piece of data together with the chain of steps that produced it. The start state
is the input with an empty chain. From each state, every plugin that fits the
data produces a new state one layer deeper. Figure 3 shows the loop.

![Figure 3. The bounded beam search. The inner loop tries every fitting plugin; the outer loop moves to the next most promising state.](images/search.svg){width=78%}

Three ideas keep the search fast and safe:

- **Bounded beam.** Only the best few waiting states are kept (the *beam
  width*). States are ordered by total plugin cost, then by whether the data
  still looks like another encoding (a strong sign that there is another layer),
  then by text quality.
- **Duplicate detection.** Each output is fingerprinted with SHA-256. If two
  different chains produce the same data, only the first is kept. This stops
  loops such as ROT13 followed by ROT13.
- **Limits and early stopping.** The search stops at a maximum depth, a maximum
  number of states or a time budget. It also stops early as soon as a flag
  pattern matches or the output clearly reads as English.

## 2.4 Plugin interface

Every transformation is a plugin: a small class with four members.

| Member | Purpose |
|---|---|
| `detect(state)` | Returns a confidence from 0 to 1 that the plugin applies. Must be cheap. |
| `apply(state)` | Returns the transformed data (the next layer). |
| `cost` | A number for how expensive the plugin is. Brute-force attacks cost more than decoders. |
| `explain(params)` | A one-line, human-readable description of what was done. |

Adding a new cipher means writing one class and adding it to
`plugins/registry.py`. The search engine does not change. The default registry
contains 19 plugins, plus one Caesar plugin per shift and one Affine plugin per
valid key.

## 2.5 Validation and status labels

A score alone is not proof: random text can look a little like English. Every
result therefore gets one of three labels (`validation/status.py`):

| Label | Rule |
|---|---|
| **VERIFIED** | A hard check passed *and* the whole chain was re-run from the original input and produced the same output. The hard check is a flag pattern match, or for RSA, re-encrypting the recovered message gives the ciphertext again (m^e mod n = c). |
| **PARTIALLY VERIFIED** | The output reads as English, or it came only from keyless decoding (such as hex or Base64) and is clean, readable text that does not look like yet another encoding. No hard check confirms it. |
| **UNSOLVED** | Neither of the above. The best leads are still shown, clearly marked. |

The same rules drive the web page, where the labels appear as *Solved*,
*Probably solved* and *Not solved*.

# III. Implementation Details

## 3.1 Technology

CipherMind is written in Python 3.10+ (tested on 3.12). The cryptanalysis uses
only the Python standard library. The `cryptography` package [15] is used for the
modern-cryptography toolbox and to generate AES test data. `bcrypt` and
`argon2-cffi` are optional and only needed for those two password-hash formats.
The web server uses the standard-library `http.server` module [17], so no web
framework is required. The project has 121 Python files: about 10,600 lines of
application and benchmark code, plus 30 test files.

## 3.2 Encodings

Keyless decoders for Base64, Base32, Base58, Base85, hexadecimal, binary, octal,
decimal, URL encoding, HTML entities, Morse code and reversed text. Two extra
plugins decode Base64 or hex and then decompress gzip or zlib data. Each decoder
checks its alphabet strictly in `detect()` so that, for example, plain English is
not decoded as Base64 by accident.

## 3.3 Classical ciphers

- **Caesar / ROT13, Atbash and Affine.** The key spaces are tiny (25 shifts, 1
  Atbash, 311 Affine keys), so every key is tried and each output is scored.
- **Vigenère.** The key length is estimated with the Kasiski examination [11]
  and the index of coincidence [12]. Each key letter is then chosen from English
  letter frequencies, and the whole key is refined by hill climbing on quadgram
  fitness.
- **Simple substitution.** The key starts from a frequency-based guess and is
  improved by swapping pairs of letters while the quadgram score rises, in the
  style of Jakobsen [13]. Up to 12 random restarts (seeded, so results are
  repeatable) avoid getting stuck. Restarts stop early once the text reads as
  English.
- **XOR.** For single-byte and repeating-key XOR, the key length is estimated
  from the data, and each key byte is chosen by English character frequency
  (including the space) and then refined on the whole text. If the challenge
  starts with a known flag prefix such as `CTF{`, a separate plugin recovers the
  key directly from the known plaintext.

## 3.4 Scoring

Each candidate output is scored by `scoring/scorer.py` as a weighted mix of:
printable-character ratio (20%), the share of real English words (30%) and
English quadgram fitness (50%). Shannon entropy [10] and the change in entropy
from the previous layer are recorded too, because a correct decoding step usually
lowers entropy. Two rules were added after testing. Single letters and rare
two-letter "words" count strictly, so leetspeak flags such as
`PGS{y4l3e5_0s_p0q3}` are not mistaken for English. Very short outputs (fewer than
four letters) are not given a quadgram score at all, so tiny junk results cannot
score as perfect English.

## 3.5 Modern cryptography

- **RSA weakness checks** (`modern/rsa_solver.py`). CipherMind reads `n`, `e` and
  `c` from pasted text, including numbers split across several lines, and tries
  three well-known weaknesses [14]: a small public exponent with a small message
  (an exact integer e-th root), primes that are too close together (Fermat
  factorisation) and two keys that share a prime (greatest common divisor). Every
  recovered message is *proved* by re-encrypting it. If the recovered message is
  itself encoded, it is passed back into the multi-layer search.
- **Number theory** (`maths/number_theory.py`). The arithmetic behind these
  checks is kept in one small module of textbook algorithms [14]: the extended
  Euclidean algorithm, the modular inverse built on it, the Chinese remainder
  theorem and an exact integer root for very large numbers. RSA uses the inverse
  to compute the private exponent `d` from `e`, and the Affine cipher uses the
  same function modulo 26. The Chinese remainder theorem is implemented and
  tested but not yet used by an attack. It is the base for Håstad's broadcast
  attack, which is listed as future work.
- **Hash audit** (`modern/hash_identifier.py`, `modern/hash_cracking.py`). The
  hash type is identified from its length and format (MD5, SHA-1, SHA-2 family,
  NTLM, bcrypt, Argon2 and others). For fast hashes, a bundled list of common
  passwords is tried. This is a small dictionary audit, not a replacement for
  dedicated tools such as hashcat [16]. Slow password hashes (bcrypt, Argon2) are
  reported as such.
- **AES checks** (`modern/aes_checks.py`, `modern/encryption_hint.py`). Random-looking
  data is checked for repeated 16-byte blocks, a sign that AES was used in ECB
  mode. CipherMind reports the weakness but explains that the message cannot be
  recovered without the key.
- **Toolbox** (`modern/cli.py`). AES, RSA, Diffie–Hellman, ECC and hashing helpers
  for learning, built on the `cryptography` package.

## 3.6 Reporting and solve scripts

The command line prints the top results with the chain, the quality score, the
flag check and the status. With `--save-script`, it writes a standalone Python
script (standard library only) that reproduces the solution step by step, so a
student can study or reuse the exact steps.

## 3.7 Web interface

`backend/server.py` is a small threaded HTTP server that listens on `127.0.0.1`
only, so it cannot be reached from other machines. It serves:

| Address | Purpose |
|---|---|
| `GET /` | The web page (Figure 4): paste, press Solve, read the result |
| `POST /api/solve` | Solves one challenge and returns JSON (`backend/simple_api.py`) |
| `GET /health` | Quick check that the server is running |

The page shows only what a user needs: the status in plain words, the answer
with a Copy button, and each method used, in order, with a one-sentence
explanation and the output of that step. All engine output is inserted as text,
never as HTML, so a challenge cannot inject code into the page. Requested file
paths are resolved and checked with `os.path.commonpath`, so only files inside
the `webapp/` folder can be served. Input is limited to 1 MB.

## 3.8 Testing

The project has **208 unit tests**, written with Python's `unittest` framework [18]
(`python3 -m unittest discover -s tests`).
They cover encoding round-trips, every cipher with known keys, scoring, the
search engine, status labels, the RSA checks, the number-theory helpers, the AES
hint, solve-script generation, the web API and the web server. All pass. One extra test documents
a known limit (a classical cipher hidden *between* two encodings) and is marked
as an expected failure, so it is visible rather than hidden.

A dedicated test (`tests/test_every_algorithm.py`) runs each of the 18 encodings
and ciphers on a single word, a flag and a sentence, through the same path as the
web page. It found two real bugs that larger tests had missed: short answers such
as "Hello" were reported as *not solved* because they were too short for the
English test, and tiny junk outputs could score as perfect English. Both were
fixed.

## 3.9 Benchmark results

A labelled benchmark (`benchmark/`) runs CipherMind on 112 CTF-style challenges
and records every result in `benchmark/results.md` and `benchmark/results.csv`.
The challenges come from two sources:

- **Generated** (76 challenges). A generator with a fixed random seed picks the
  flags, keys and layers, so the set is the same on every run.
- **Hand-written** (36 challenges). A fixed set written by the project team in
  the style of beginner CTF challenges. It covers what the generator leaves
  out: Base58, Morse code, HTML entities, reversed text, compressed data, new
  messages and keys for the classical ciphers, and fixed chains of up to four
  layers. Some chains were chosen because we expected them to be hard. Two
  inputs must *not* be solved: real AES output and random bytes.

Both sets were written for this project. None of the challenges is copied from a
CTF platform.

| Category | Solved | Total | Solve rate |
|---|---:|---:|---:|
| Encodings | 44 | 44 | 100% |
| Classical ciphers | 31 | 31 | 100% |
| Multi-layer chains | 21 | 24 | 88% |
| Weak RSA | 9 | 9 | 100% |
| Not breakable (correctly refused) | 4 | 4 | 100% |
| **Overall** | **109** | **112** | **97.3%** |

| Source | Solved | Total | Solve rate |
|---|---:|---:|---:|
| Generated | 76 | 76 | 100% |
| Hand-written | 33 | 36 | 92% |

A challenge counts as solved when the expected flag or plaintext is recovered
(for long English texts, at least 95% of characters match). For the inputs that
are not breakable (two strong RSA keys, AES output and random bytes), success
means the tool does *not* claim a verified answer. In all 96 search challenges
that were solved, the right answer was the first result shown.

The three unsolved challenges are all hand-written multi-layer chains. For each
one the benchmark records why the search stopped:

| Challenge | What happened | Cause |
|---|---|---|
| Reversed Base64 (no `=` padding) | Search stopped after 1 state | The reversed text still looks like valid Base64, so only the Base64 decoder is tried. It gives unreadable bytes and the Reverse plugin never runs. |
| Base64 → Caesar → Base64 | Search stopped after 2 states | After the first Base64 layer, the Caesar-shifted text still looks like Base64. Decoding it gives bytes, not text, so the search has nothing left to try. |
| Hex → Atbash → Base32 | No answer after 347 states | The Atbash step is tried and gives the right Base32 text. But every Caesar and Affine key also gives text that looks like Base32, so more than 300 states compete for a beam of 5 and the right one is dropped. |

The first two have the same root cause. When data looks like an encoding,
CipherMind tries only the matching decoder. This keeps the search small and
fast, but it means a classical cipher or a reversal hidden *between* two
encodings can be missed. The third shows the limit of a narrow beam: a letter
cipher applied to Base32 text cannot be told apart from its wrong keys until the
next layer is decoded. Both limits are listed in Section 5.2.

An earlier run of the generated set solved 71 of 76 (93.4%). The five failures
were three repeating-key XOR and two substitution challenges. XOR key bytes had
been chosen from letter statistics only, so a byte one bit off (which swaps the
case of letters) could win. Key bytes are now scored with English character
frequency including the space and refined on the whole text. Substitution now
uses more restarts. Because both sets were written by the project team, these
numbers do not mean that every real CTF challenge will be solved.

# IV. Usage Guide

## 4.1 Installation

CipherMind needs Python 3.10 or newer.

```bash
git clone https://github.com/KuysengMarakat/CipherMind.git
cd CipherMind
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
```

`requirements.txt` installs `cryptography` (required for the modern toolbox) and
`bcrypt` and `argon2-cffi` (optional, only for those hash formats).

## 4.2 Command line

Run the tool, paste a challenge and press Enter. Several lines pasted at once
(for example `n`, `e` and `c`) are read together.

```bash
python3 main.py
```

For RSA challenges, or anything long, save the challenge in a text file and pass
the file name:

```bash
python3 main.py challenge.txt
```

**Example 1, a multi-layer flag.** Given the input from Section 1.1, CipherMind
prints (shortened):

```
MULTI-LAYER SEARCH
------------------------------------------------------
STATUS          : VERIFIED
Meaning         : flag pattern matched and the chain was re-run successfully

#1  Hexadecimal -> Base64 -> Caesar (Shift 13)
Result  : CTF{l4y3r5_0f_c0d3}
Flag check: FLAG PATTERN MATCHED
Status    : VERIFIED
```

**Example 2, a Vigenère sentence without a flag.** The key is recovered
automatically. Because there is no flag to check, the result is labelled
*partially verified*:

```
STATUS          : PARTIALLY VERIFIED
#1  Vigenere Automatic Analysis
Result  : the secret meeting is at dawn near the old bridge by the river ...
```

**Example 3, a weak RSA key.** A file containing `n`, `e` and `c` whose primes are
close together:

```
RSA WEAKNESS CHECKS
------------------------------------------------------
Key 1  Small-exponent root    not applicable  (c is not an exact e-th power)
Key 1  Fermat factorisation   SOLVED          (p and q are close together;
                                               re-encryption gives c again)
Recovered       : CTF{weak_rsa_key}
STATUS          : VERIFIED
```

Useful options:

| Option | Effect |
|---|---|
| `--flag-pattern REGEX` | Use a custom flag format, for example `'HTB\{.*\}'` |
| `--save-script FILE` | Write a standalone Python solve script for the top result |
| `--details` | Show input analysis and decoding details |
| `--top N` | Show the top N results |
| `--depth`, `--beam-width`, `--max-states`, `--time-budget` | Tune the search limits |
| `--once` | Analyse one input and exit |

## 4.3 Web interface

Start the local server (no extra installation is needed):

```bash
python3 backend/server.py          # then open http://localhost:8000
```

On the page, paste a challenge and press **Solve** (or Ctrl + Enter). An
optional flag prefix can be set under **Options**. Figure 4 shows the multi-layer
example: the answer, then each step in order with what it produced. Figure 5
shows the honest result for AES-encrypted data.

![Figure 4. The web page solving the hex → Base64 → ROT13 example.](images/web-solved.png){width=56%}

![Figure 5. AES-encrypted data: CipherMind explains why it stops instead of guessing.](images/web-aes.png){width=60%}

## 4.4 Tests and benchmark

```bash
python3 -m compileall -q .                 # syntax check of every file
python3 -m unittest discover -s tests      # 208 unit tests
python3 benchmark/run_benchmark.py         # writes benchmark/results.md and .csv
```

# V. Conclusion and Future Work

## 5.1 Conclusion

CipherMind meets its objectives:

| Objective | Result |
|---|---|
| Plugin interface | Done. 19 plugins plus keyed Caesar and Affine variants; new ciphers need one class. A developer guide shows how. |
| Multi-layer search | Done. Bounded beam search with SHA-256 de-duplication, limits and early stopping. |
| Scoring and validation | Done. Three status labels; VERIFIED always needs a hard check and a chain re-run. |
| Coverage | Done. 12 encodings, 5 classical ciphers, XOR, hash audit, 3 RSA weaknesses, AES-ECB detection. |
| Explanations | Done. Steps in order with keys, plain-language web page and solve scripts. |
| Two interfaces | Done. Command line and web page, both using the same engine. |
| Honest measurement | Done. 208 unit tests and a 112-challenge benchmark (97.3%), with the reason recorded for each failure. |

The most important design decision was to keep the tool honest. A result is
called *verified* only when it has been proved, every unsolved case is reported
as unsolved, and secure cryptography is never presented as broken.

## 5.2 Limitations

- A very short text XOR-encrypted with an unknown multi-byte key (for example a
  five-letter word) cannot be solved reliably, because many keys give readable
  letters.
- A classical cipher or a reversal hidden *between* two encodings can be missed.
  Either the middle layer still looks like valid Base64, so only the Base64
  decoder is tried, or the right key is dropped from the beam because every
  wrong key looks just as promising. This caused the three benchmark failures
  (Section 3.9).
- Both benchmark sets were written by the project team. They measure coverage
  of known techniques, not performance on unseen real competitions.
- Correctly used AES and properly generated RSA cannot be broken, by design.

## 5.3 Future work

- Add further RSA weakness checks from the literature: Wiener's attack on small
  private exponents [19], Håstad's broadcast attack [20], common-modulus attacks
  and small-factor search, each with the same re-encryption proof. The Chinese
  remainder theorem needed for Håstad's attack is already in `maths/`.
- Add an educational CBC padding-oracle helper for local practice servers [21].
- Handle a classical cipher between two encodings, for example by allowing cheap
  classical plugins on encoded-looking data at a higher cost.
- Add a step-by-step workbench for building and inspecting a chain by hand. An
  early prototype is kept on the `frontend-workbench` branch of the repository.
- Extend the benchmark with published educational challenges (picoCTF [2],
  CryptoHack [3]) so results are not limited to challenges written by the team.
- Improve the search itself: go back and try another branch when a chain reaches
  a dead end, and drop branches that cannot lead to text.
- Add more hard checks for the *verified* label, such as a known file signature
  or valid JSON, so that answers without a flag format can also be proved.
- Check AES challenges that give the key or reuse a CTR nonce, where the
  message can be recovered without breaking AES.
- Package the tool so it installs as a single `ciphermind` command.
- Use machine learning to identify classical cipher types before searching
  [22], [23].
- Optional, off-by-default lookups in public factor databases such as FactorDB
  [24] for RSA moduli that have already been factored.

# VI. References

[1] CTFtime, "CTFtime.org." [Online]. Available: https://ctftime.org/. Accessed: Nov. 15, 2026.

[2] Carnegie Mellon University, "picoCTF." [Online]. Available: https://picoctf.org/. Accessed: Nov. 15, 2026.

[3] CryptoHack, "CryptoHack: A free, fun platform for learning modern cryptography." [Online]. Available: https://cryptohack.org/. Accessed: Nov. 15, 2026.

[4] GCHQ, "Automatic detection of encoded data using CyberChef Magic," CyberChef Wiki, GitHub, 2019. [Online]. Available: https://github.com/gchq/CyberChef/wiki/Automatic-detection-of-encoded-data-using-CyberChef-Magic. Accessed: Nov. 15, 2026.

[5] Ciphey contributors, "Ciphey," GitHub repository. [Online]. Available: https://github.com/bee-san/Ciphey. Accessed: Nov. 15, 2026.

[6] RsaCtfTool contributors, "RsaCtfTool: RSA attack tool (mainly for CTF)," GitHub repository. [Online]. Available: https://github.com/RsaCtfTool/RsaCtfTool. Accessed: Nov. 15, 2026.

[7] J. Katz and Y. Lindell, *Introduction to Modern Cryptography*, 3rd ed. Boca Raton, FL, USA: CRC Press, 2020.

[8] A. J. Menezes, P. C. van Oorschot, and S. A. Vanstone, *Handbook of Applied Cryptography*. Boca Raton, FL, USA: CRC Press, 1996.

[9] S. Russell and P. Norvig, *Artificial Intelligence: A Modern Approach*, 4th ed. Hoboken, NJ, USA: Pearson, 2020.

[10] C. E. Shannon, "A mathematical theory of communication," *Bell System Technical Journal*, vol. 27, no. 3, pp. 379–423, 1948.

[11] F. W. Kasiski, *Die Geheimschriften und die Dechiffrir-Kunst*. Berlin, Germany: E. S. Mittler und Sohn, 1863.

[12] W. F. Friedman, *The Index of Coincidence and Its Applications in Cryptography*, Riverbank Publication No. 22. Geneva, IL, USA: Riverbank Laboratories, 1922.

[13] T. Jakobsen, "A fast method for cryptanalysis of substitution ciphers," *Cryptologia*, vol. 19, no. 3, pp. 265–274, 1995.

[14] D. Boneh, "Twenty years of attacks on the RSA cryptosystem," *Notices of the American Mathematical Society*, vol. 46, no. 2, pp. 203–213, 1999.

[15] Python Cryptographic Authority, "cryptography documentation." [Online]. Available: https://cryptography.io/. Accessed: Dec. 6, 2026.

[16] hashcat, "hashcat: advanced password recovery." [Online]. Available: https://hashcat.net/hashcat/. Accessed: Nov. 15, 2026.

[17] Python Software Foundation, "http.server: HTTP servers," Python 3 documentation. [Online]. Available: https://docs.python.org/3/library/http.server.html. Accessed: Dec. 6, 2026.

[18] Python Software Foundation, "unittest: Unit testing framework," Python 3 documentation. [Online]. Available: https://docs.python.org/3/library/unittest.html. Accessed: Dec. 6, 2026.

[19] M. J. Wiener, "Cryptanalysis of short RSA secret exponents," *IEEE Transactions on Information Theory*, vol. 36, no. 3, pp. 553–558, 1990.

[20] J. Håstad, "Solving simultaneous modular equations of low degree," *SIAM Journal on Computing*, vol. 17, no. 2, pp. 336–341, 1988.

[21] S. Vaudenay, "Security flaws induced by CBC padding: Applications to SSL, IPSEC, WTLS...," in *Advances in Cryptology: EUROCRYPT 2002*, Lecture Notes in Computer Science, vol. 2332. Berlin, Germany: Springer, 2002, pp. 534–545.

[22] E. Leierzopf, N. Kopal, B. Esslinger, H. Lampesberger, and E. Hermann, "A massive machine-learning approach for classical cipher type detection using feature engineering," in *Proc. 4th Int. Conf. Historical Cryptology (HistoCrypt 2021)*, 2021, pp. 111–120, doi: 10.3384/ecp183164.

[23] E. Leierzopf, V. Mikhalev, N. Kopal, B. Esslinger, H. Lampesberger, and E. Hermann, "Detection of classical cipher types with feature-learning approaches," in *Data Mining (AusDM 2021)*, Communications in Computer and Information Science, vol. 1504. Singapore: Springer, 2021, pp. 152–164, doi: 10.1007/978-981-16-8531-6_11.

[24] FactorDB, "factordb.com." [Online]. Available: http://factordb.com/. Accessed: Nov. 15, 2026.
