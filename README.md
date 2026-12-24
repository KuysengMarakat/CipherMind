# CipherMind — Intelligent Multi-Layer Cryptanalysis Toolkit

CipherMind is an educational Python tool for CTF cryptography challenges. A
challenge often hides the flag under several layers, for example hex, then
Base64, then a Caesar shift. CipherMind works out **which transformations were
used, in what order, and with which keys**, then shows the answer, each step,
and an honest status: *Solved*, *Probably solved* or *Not solved*.

It treats solving as a **search**. Each decoder or cipher-breaker is a small
plugin, a beam search tries chains of plugins, and every result is scored and
checked.

It cannot break correctly used AES or RSA, and it says so instead of guessing.

> For authorised use only: CTF challenges, coursework, and data you own or are
> permitted to analyse.

---

## Project scope

The scope follows the project proposal (Table 3).

| In scope | Out of scope |
|---|---|
| Text, hex and small binary input, pasted or from a file | Large forensic images, network captures, steganography |
| Encodings, classical ciphers and XOR | Breaking correctly used AES, RSA or other modern algorithms |
| Checks for known weaknesses in RSA keys, and AES in ECB mode | New attacks, side channels, attacks on live systems |
| Hash identification and dictionary checks on hashes you are allowed to test | Cracking hashes or ciphertexts from real systems without permission |
| A command-line tool and a Python API | |
| A web page (a stretch goal in the proposal) | |

## What it can do

The proposal groups the work into seven modules, A to G.

| Module | What is built |
|---|---|
| A. Input intelligence | Length, character set, character frequency, Shannon entropy, file signatures, likely formats |
| B. Encodings | Base64, Base32, Base58, Base85, hex, binary, octal, decimal, URL encoding, HTML entities, Morse code, reversal, gzip and zlib |
| C. Classical ciphers | Caesar and ROT13, Atbash, Affine, Vigenère, simple substitution, single-byte and repeating-key XOR (also with a known flag prefix) |
| D. Modern-crypto analysis | Weak RSA: small exponent, primes too close together (Fermat), two keys that share a prime. Hash type identification with a dictionary check (MD5, SHA-1, SHA-2, NTLM). AES ECB detection (repeated blocks) |
| E. Maths helpers | Extended GCD, modular inverse, Chinese remainder theorem, integer n-th root |
| F. Validation | Printable ratio, English word and quadgram scores, entropy, flag patterns, and the three status labels |
| G. Explanation | Every step in order with its key or shift, the status, and a Python solve script that repeats the steps |

**Stacked layers:** the beam search peels up to ten layers, for example nine
encodings with a Caesar, Affine or XOR cipher inside. A Caesar, ROT13, Atbash,
Affine or reversal step can also sit between two encodings (for example
Base64 → ROT13 → Base64, or hex → Caesar → Base64).

---

## Installation

You need **Python 3.10 or newer**.

**1. Download the project**

```bash
git clone https://github.com/KuysengMarakat/CipherMind.git
cd CipherMind
```

**2. Create a virtual environment.** This is a private folder for the
project's packages, so nothing is installed into the rest of your computer.

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows:

```bash
python -m venv .venv
.venv\Scripts\activate
```

When it is active, the terminal line starts with `(.venv)`.

**3. Install the packages**

```bash
python -m pip install -r requirements.txt
```

---

## Usage

### 1. Command line (the main interface)

Save the challenge in a file and run:

```bash
python main.py challenge.txt --once
```

Or run `python main.py` and paste the challenge when asked.

Example output (shortened):

```
STATUS          : VERIFIED
#1  Hexadecimal -> Base64 -> Caesar (Shift 13)
Result  : CTF{l4y3r5_0f_c0d3}
```

Useful options:

| Option | What it does |
|---|---|
| `--flag-pattern 'KEY\{[^}]+\}'` | Your competition's flag format. Without it, `CTF{`, `flag{`, `picoCTF{`, `HTB{` and `THM{` are checked. |
| `--save-script solve.py` | Saves a Python script that repeats the steps. Run it with `python solve.py`. |
| `--hash-wordlist rockyou.txt` | Uses a bigger password list when the input is a hash. |
| `--details` | Shows the input statistics and the scores. |
| `--depth 15` | Peels more layers (default 10). For very deep inputs also raise `--time-budget 60`. |

See all options with `python main.py --help`.

### 2. Web page

```bash
python backend/server.py
```

Open **http://localhost:8000**, paste a challenge, press **Solve**, and read
the answer and the steps. Stop the server with `Ctrl+C`. If port 8000 is busy,
use another one: `python backend/server.py 8080`.

The server listens on this computer only (127.0.0.1). It is for local use and
demos, not for the public internet.

### 3. Python

```python
from core.search import run_search

report = run_search("5545645465336b3062444e6c4e563877633139774d48457a66513d3d",
                    max_depth=10, flag_pattern=r"CTF\{[^}]+\}")
best = report["results"][0]
print(best.text, best.status)   # CTF{l4y3r5_0f_c0d3} VERIFIED
```

---

## Examples to try

Paste one into the web page, or save it in a file and run
`python main.py file.txt --once`.

**1. Three layers (hex, then Base64, then ROT13)**

```
5545645465336b3062444e6c4e563877633139774d48457a66513d3d
```

Result: *Solved*, `CTF{l4y3r5_0f_c0d3}`, with the three steps in order.

**2. Base64**

```
Q1RGe2hlbGxvX3RlYWNoZXJ9
```

Result: *Solved*, `CTF{hello_teacher}`.

**3. Caesar cipher (the shift is found automatically)**

```
aol zljyla tllapun pz ha khdu ulhy aol vsk iypknl if aol ypcly
```

Result: *Probably solved*, `the secret meeting is at dawn near the old bridge
by the river`, Caesar shift 7. It is "probably" because there is no flag to
check the answer against.

**4. Vigenère cipher (the key is found automatically)**

```
nvkdgzkdocsc ug gsi bfnnxuqr lrp ggfhk cs eiovatugsf qsd grnyds pzqyiatgmhvzr ub gsi bfrdizqr zj mripveoetie kuz ambg es dsno tdwilxq rnee
```

Result: *Probably solved*, key `LEMON`.

**5. Morse code**

```
-- . . - / .- - / -.. .- .-- -.
```

Result: *Probably solved*, `MEET AT DAWN`.

**6. Weak RSA (paste all three lines together)**

```
n = 94438858603502606974808219655933221334320305084488100558416199781699235952529
e = 3
c = 114195671717945803945850533072037610636858976966855297125
```

Result: *Solved*, `CTF{rsa}`. The exponent is small and the message is short,
so the message is the exact cube root of `c`.

**7. Something that cannot be broken**

```
591ee3a86d32f7bc81460bd0955a1fe4a96e33f8bd82470cd1965b20e5aa6f34f9be83480dd2975c21e6ab7035fabf84
```

Result: *Not solved*. 96 hex characters can be a SHA-384 hash or AES output.
CipherMind tries common passwords, none match, and it explains that neither a
hash nor correct AES can be turned back without the key.

---

## What the status means

| Web page | Command line | Meaning |
|---|---|---|
| **Solved** | VERIFIED | A flag pattern matched (`CTF{…}`, `flag{…}`, `picoCTF{…}`, `HTB{…}`, `THM{…}`) and running all the steps again gives the same result. |
| **Probably solved** | PARTIALLY VERIFIED | The result reads like English or is a clean decode, but nothing proves it. |
| **Not solved** | UNSOLVED | No convincing result. |

If your competition uses another flag format, type its prefix (for example
`KEY{`) under **Options** on the web page, or use `--flag-pattern` on the
command line.

---

## Testing and benchmark

```bash
python -m unittest discover -s tests
python benchmark/run_benchmark.py          # 123 challenges, about 45 seconds
```

The proposal (objective 6) asks for at least 100 labelled challenges. The
benchmark has 123: 87 generated and 36 hand-written, covering encodings,
classical ciphers, stacked layers, weak RSA and hashes, plus inputs that must
*not* be solved (strong RSA, real AES, random bytes). The current result is
123 of 123 (100%). It writes `benchmark/results.md` with the solve rate per
category and the reason for any failure. See
[benchmark/README.md](benchmark/README.md).

---

## Dependencies

- **Python 3.10 or newer.** The solver itself uses only the standard library
  (big-number maths, `base64`, `zlib`, `hashlib`, `http.server`, `unittest`).
- **`cryptography`**: makes real AES ciphertext for the benchmark and tests.
- **`bcrypt`** and **`argon2-cffi`**: optional, only for those two password-hash
  formats.

All three are installed by step 3 of the installation. The proposal planned
PyCryptodome, SymPy, gmpy2 and pytest; the standard library turned out to be
enough, and the tests use the built-in `unittest`.

## Project structure

```
main.py              Command-line tool
backend/             Web server that connects the page to the engine
webapp/              The web page
core/                Search engine (beam search)
candidates/          Picks which plugins fit the current data
input_intelligence/  Module A: character set, entropy, formats, file signatures
plugins/             One class per encoding, cipher or attack
decoders/            Module B: encoding helpers
classical/           Module C: classical cipher maths and attacks
modern/              Module D: RSA and AES weakness checks, hashes
maths/               Module E: extended GCD, modular inverse, CRT, integer root
scoring/             Module F: how English-like a result is
validation/          Module F: the rules for the three status labels
reporting/           Module G: solve-script generator
tests/               Unit tests
benchmark/           Challenge sets, runner and results
data/                English word and quadgram lists
docs/                Guides to the code
```

- Where to start reading the code: [docs/architecture.md](docs/architecture.md).
- How to add a new encoding or cipher:
  [docs/plugin-developer-guide.md](docs/plugin-developer-guide.md).

## Future work

**Planned in the proposal, not built yet:**

1. More RSA checks from Table 7: Håstad broadcast, common modulus, Wiener's
   attack, and small-factor search.
2. AES key and nonce reuse checks (Section 4.3).
3. hashcat or a bigger built-in password list for hashes. Today the built-in
   list is about 50,000 words plus leetspeak forms; users can give their own
   list, such as rockyou.txt.
4. Benchmark challenges from picoCTF, CryptoHack and public write-ups
   (Section 4.5). The current benchmark was written by the project team.

**Known limits of the search:**

5. Vigenère, XOR or substitution hidden between two encodings. Caesar, ROT13,
   Atbash, Affine and reversal are found there. These three have too many keys
   to try one by one, and the middle text is not English, so the normal key
   attacks have nothing to measure. They need a new attack that picks the key
   whose result decodes cleanly.
6. Very short Vigenère or substitution text: there are not enough letters to
   measure.
7. Repeating-key XOR without a known flag prefix.

## Scope and honesty

- CipherMind cannot break correctly used AES or RSA, and reports such inputs
  as not solved.
- A good score is not proof. Trust a result fully only when it is **Solved**.
- Use the tool only on data you own or are authorised to analyse.
