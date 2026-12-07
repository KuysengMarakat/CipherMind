# CipherMind — Intelligent Multi-Layer Cryptanalysis Toolkit

CipherMind is a local, educational Python tool for solving CTF-style
cryptography challenges. You paste an unknown ciphertext and it works out
**which transformations were used, in what order, and with which keys**,
then shows the steps and an honest status label.

It combines input analysis, a plugin library of decoders and cipher-breakers,
a bounded multi-layer search, candidate scoring, and checks for common
weaknesses in RSA and AES. It **cannot** break correctly implemented modern
cryptography, and it says so clearly when that is the case.

> For authorized use only: CTF challenges, coursework, and data you own or are
> permitted to analyse.

---

## Project structure

```
main.py              Command-line tool and input router
core/                Search engine (beam search) and data models
candidates/          Picks which plugins fit the current data
input_intelligence/  Profiles input: character set, entropy, formats
plugins/             One class per encoding, cipher or attack
classical/           Classical cipher maths and attacks
modern/              RSA/AES weakness checks, hashes, and a key-based toolbox
maths/               Number theory: extended GCD, modular inverse, CRT, integer root
scoring/             Judges how English-like a result is
validation/          VERIFIED / PARTIALLY VERIFIED / UNSOLVED rules
reporting/           Solve-script generator
decoders/            Encoding helpers
webapp/              Web page: paste a challenge, get the answer and how
backend/             Web server connecting the page to the engine
tests/               Automated unit tests
benchmark/           Challenge set, runner and results
docs/                Project guide, final report, crypto notes
data/                English word and quadgram lists
```

A full guide to the code, with where to start reading, is in
[docs/architecture.md](docs/architecture.md). To add your own encoding or cipher,
follow [docs/plugin-developer-guide.md](docs/plugin-developer-guide.md).

The final project report is in Word, [docs/final-report.docx](docs/final-report.docx),
and PDF, [docs/final-report.pdf](docs/final-report.pdf). Both are built from
[docs/final-report.md](docs/final-report.md) with `python3 docs/build_report.py`.
The PDF needs pandoc, Google Chrome or Chromium, and pdftotext. The Word file also
needs Node.js with the `docx` package and LibreOffice.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python3 main.py
```

Then paste a challenge at the prompt. Example:

```
Ciphertext / encoded input: 5545645465336b3062444e6c4e563877633139774d48457a66513d3d

#1  Hexadecimal -> Base64 -> Caesar (Shift 13)
Result  : CTF{l4y3r5_0f_c0d3}
STATUS  : VERIFIED
```

You can also read a challenge from a file (needed for RSA, whose values span
several lines):

```bash
python3 main.py challenge.txt
```

---

## What it can solve

- **Encodings:** Base64, Base32, Base58, Base85, hexadecimal, binary, octal,
  decimal, URL encoding, HTML entities, Morse code.
- **Stacked layers:** for example hex → Base64 → ROT13, up to four deep.
- **Classical ciphers:** Caesar/ROT13, Atbash, Affine, Vigenère (Kasiski and
  index of coincidence, then quadgram hill climbing), simple substitution
  (hill climbing), single-byte and repeating-key XOR.
- **Weak RSA:** paste `n`, `e`, `c` and it runs small-exponent root, Fermat
  factorisation and shared-factor GCD, proving each answer by re-encryption.
- **Hashes:** identifies likely types and runs a bounded local dictionary
  audit (MD5, NTLM, SHA family, bcrypt, Argon2).

When the input looks like modern encryption (for example AES), it says so and
reports whether the data shows the ECB-mode weakness, instead of guessing.

## Status labels

Every result is labelled:

- **VERIFIED** — a flag pattern matched and re-running the whole chain from the
  original input reproduces the same output.
- **PARTIALLY VERIFIED** — the output reads like English, but no hard check
  confirms it.
- **UNSOLVED** — no convincing result; the best leads are still shown.

By default, common flag formats are recognised (`CTF{…}`, `flag{…}`,
`picoCTF{…}`, `HTB{…}`, `THM{…}`). Set your own with `--flag-pattern`.

## Useful options

| Option | Purpose |
|--------|---------|
| `--flag-pattern 'KEY\{.*\}'` | Use your competition's flag format |
| `--save-script solve.py` | Write a standalone Python script that reproduces the solution |
| `--details` | Show step-by-step reasoning and scores |
| `--single` | Use the simple single-pass analysis instead of multi-layer search |
| `--once` | Analyse one input and exit |

## Example: generated solve script

`--save-script` writes a self-contained script (standard library only):

```python
text = '5545645465336b3062444e6c4e563877633139774d48457a66513d3d'
text = bytes.fromhex("".join(text.split())).decode("utf-8")   # hex
text = base64.b64decode(...).decode("utf-8")                  # Base64
text = caesar(text, 13)                                       # ROT13
print(text)   # CTF{l4y3r5_0f_c0d3}
```

---

## Modern cryptography toolbox

Separate helper commands for *using* cryptography (not for breaking it). They
require the correct keys and are not run automatically on unknown input.

```bash
python3 main.py crypto aes keygen --bits 256
python3 main.py crypto rsa keygen --private-out priv.pem --public-out pub.pem
python3 main.py crypto dh demo
python3 main.py crypto ecc demo
python3 main.py hash digest --algorithm sha256 --text "hello"
python3 main.py hash identify --value <hash>
```

Run `python3 main.py crypto --help` or `python3 main.py hash --help` for all
commands.

---

## Web interface

Start the web server (standard library only, no extra install):

```bash
python3 backend/server.py
```

Then open http://localhost:8000. Paste a challenge, press **Solve**, and see the
answer, whether it is verified, and each method used, in order, with a plain
explanation.

The page is solved by the same Python engine as the command-line tool. The server
listens on this computer only (127.0.0.1); it is for local use and demos, not for
the public internet.

## Testing

```bash
python3 -m compileall -q .
python3 -m unittest discover -s tests
```

## Benchmark

A labelled set of 112 CTF-style challenges measures the tool honestly: 76 made
by a seeded generator and 36 written by hand.

```bash
python3 benchmark/run_benchmark.py
```

It writes `benchmark/results.md` (solve rate per category and per source, plus
the reason for every unsolved challenge) and `benchmark/results.csv`. The
current result is 109 of 112 solved (97.3%). See
[benchmark/README.md](benchmark/README.md).

---

## Requirements

- Python 3.10 or newer.
- `cryptography` (for the AES/RSA/DH/ECC toolbox).
- Optional: `bcrypt` and `argon2-cffi` (only for bcrypt/Argon2 password
  hashing; the rest of the tool works without them).

## Scope and honesty

- CipherMind cannot break correctly implemented AES or RSA, and reports such
  inputs as unsolved rather than guessing.
- A high quality score is a heuristic, not proof. Trust a result only when it
  is VERIFIED, or confirm it yourself.
- Hash identification is heuristic, and dictionary auditing only tests the
  candidates supplied; a miss does not prove a hash is unrecoverable.
- Use the toolkit only on data, keys and hashes you own or are authorised to
  analyse.
