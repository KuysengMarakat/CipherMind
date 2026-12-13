# CipherMind — Intelligent Multi-Layer Cryptanalysis Toolkit

CipherMind is an educational Python tool for solving CTF-style cryptography
challenges. You paste an unknown ciphertext into a web page and it works out
**which transformations were used, in what order, and with which keys**. It
then shows the answer, each step, and an honest status: *Solved*, *Probably
solved* or *Not solved*.

It cannot break correctly used AES or RSA, and it says so clearly instead of
guessing.

> For authorized use only: CTF challenges, coursework, and data you own or are
> permitted to analyse.

---

## Run it in 4 steps

You need **Python 3.10 or newer**.

### 1. Download the project

```bash
git clone https://github.com/KuysengMarakat/CipherMind.git
cd CipherMind
```

### 2. Create a virtual environment

A virtual environment (`.venv`) is a private folder for this project's
packages, so nothing is installed into the rest of your computer.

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

### 3. Install the packages

```bash
python -m pip install -r requirements.txt
```

### 4. Start the web server

```bash
python backend/server.py
```

The terminal shows:

```
CipherMind web server
  Open:  http://localhost:8000
  Stop:  Ctrl+C
```

Open **http://localhost:8000** in a browser. Paste a challenge, press
**Solve**, and read the answer and the steps.

To stop the server, press `Ctrl+C` in the terminal. If port 8000 is already in
use, choose another one: `python backend/server.py 8080`.

The server listens on this computer only (127.0.0.1). It is for local use and
demos, not for the public internet.

---

## Examples to try

Copy one input, paste it into the page, and press **Solve**.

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

Result: *Not solved*. CipherMind explains that this looks like modern
encryption and cannot be read without the key.

---

## What it can solve

- **Encodings:** Base64, Base32, Base58, Base85, hexadecimal, binary, octal,
  decimal, URL encoding, HTML entities, Morse code, reversed text.
- **Stacked layers:** for example hex → Base64 → ROT13, up to four deep,
  including a Caesar, Atbash or reversal step between two encodings (for
  example Base64 → ROT13 → Base64).
- **Classical ciphers:** Caesar/ROT13, Atbash, Affine, Vigenère, simple
  substitution, single-byte and repeating-key XOR.
- **Weak RSA:** small exponent, primes that are too close together, and two
  keys that share a prime. Each answer is proved by encrypting it again.
- **Hashes:** identifies the likely type and tries common passwords,
  dictionary words and their leetspeak forms (or your own password list).
  A hash cannot be reversed, so a password that is in no list stays
  *Not solved*, and the page shows what was tried.

## What the status means

| On the page | Meaning |
|---|---|
| **Solved** | A flag pattern matched (`CTF{…}`, `flag{…}`, `picoCTF{…}`, `HTB{…}`, `THM{…}`) and running all the steps again gives the same result. |
| **Probably solved** | The result reads like English or is a clean decode, but nothing proves it. |
| **Not solved** | No convincing result. |

If your competition uses another flag format, type its prefix (for example
`KEY{`) under **Options** on the page.

---

## Check that everything works

```bash
python -m unittest discover -s tests       # 212 unit tests
python benchmark/run_benchmark.py          # 123 challenges, about 45 seconds
```

The benchmark has 87 generated and 36 hand-written challenges. The current
result is 123 of 123 solved (100%). It writes `benchmark/results.md` with the
reason for each unsolved challenge. See [benchmark/README.md](benchmark/README.md).

---

## Dependencies

- Python 3.10 or newer.
- `cryptography`: used for the AES checks and the modern-cryptography helpers.
- `bcrypt` and `argon2-cffi`: optional, only for those two password-hash
  formats.

All three are installed by step 3. The web server itself uses only the Python
standard library.

## Project structure

```
backend/             Web server that connects the page to the engine
webapp/              The web page
main.py              Command-line version of the same tool
core/                Search engine (beam search)
candidates/          Picks which plugins fit the current data
input_intelligence/  Profiles the input: character set, entropy, formats
plugins/             One class per encoding, cipher or attack
classical/           Classical cipher maths and attacks
decoders/            Encoding helpers
modern/              RSA and AES weakness checks, hashes
maths/               Number theory: extended GCD, modular inverse, CRT, integer root
scoring/             Judges how English-like a result is
validation/          The rules for the three status labels
reporting/           Solve-script generator
tests/               Unit tests
benchmark/           Challenge sets, runner and results
data/                English word and quadgram lists
docs/                Guides to the code
```

- A guide to the code, with where to start reading:
  [docs/architecture.md](docs/architecture.md).
- How to add a new encoding or cipher:
  [docs/plugin-developer-guide.md](docs/plugin-developer-guide.md).
- The same engine also runs from the command line: `python main.py`
  (see `python main.py --help`).

## Scope and honesty

- CipherMind cannot break correctly used AES or RSA, and reports such inputs
  as not solved.
- A good score is not proof. Trust a result fully only when it is **Solved**.
- Use the tool only on data you own or are authorised to analyse.
