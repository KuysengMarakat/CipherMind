# CipherMind — Demo Guide

A 5–7 minute live demo for the supervisor. Every input below is tested and
works. Run each one, read the result out loud, and explain in one sentence.

## Before the demo

```bash
cd ~/Pictures/CipherMind_fixed_release/cipher_mind_review
source .venv/bin/activate        # if you made a virtual environment
```

Open this guide on the side so you can copy the inputs.

---

## 1. Opening line (say this)

> "CipherMind solves CTF cryptography challenges automatically. You paste an
> unknown input, and it works out which transformations were used, in what
> order, and with which keys — and it tells you honestly when it cannot."

---

## 2. Multi-layer decoding (the headline demo)

```bash
python3 main.py --once
```
Paste:
```
5545645465336b3062444e6c4e563877633139774d48457a66513d3d
```
**Result:** `CTF{l4y3r5_0f_c0d3}` — STATUS: VERIFIED
**Chain:** `Hexadecimal -> Base64 -> Caesar (Shift 13)`

Say: *"This one string was hex, then Base64, then ROT13. The tool found all
three layers by itself, and VERIFIED means the flag pattern matched."*

---

## 3. A classical cipher

```bash
python3 main.py --once
```
Paste: `KHOOR ZRUOG`
**Result:** `HELLO WORLD` (Caesar shift 3)

Say: *"It tries all 25 Caesar shifts and keeps the one that reads as English."*

---

## 4. Vigenère (shows a real attack, not brute force)

```bash
python3 main.py demo/vigenere.txt
```
**Result:** the full English sentence is recovered.

Say: *"Vigenère has a huge key space, so brute force is impossible. It estimates
the key length with the Index of Coincidence, then refines the key with quadgram
hill climbing."*

---

## 5. Weak RSA (from a file)

```bash
python3 main.py demo/rsa_challenge.txt
```
**Result:** `CTF{w3ak_rsa_sm4ll_e}` — STATUS: VERIFIED

Say: *"This RSA key uses a small exponent, e = 3. The message cubed is smaller
than the modulus, so the tool just takes the cube root — and it proves the
answer by re-encrypting it to get c again."*

---

## 6. A hash

```bash
python3 main.py --once
```
Paste: `5d41402abc4b2a76b9719d911017c592`
**Result:** recovers the password `hello` (MD5)

Say: *"A hash can't be reversed. The tool identifies it as MD5 and finds the
password by a dictionary attack."*

---

## 7. The honest limit: AES (important to show)

```bash
python3 main.py demo/aes_ecb.txt
```
**Result:** STATUS: UNSOLVED, with:
- "a multiple of 16 bytes: consistent with AES"
- "repeated block found: suggests ECB mode"
- "Correctly used AES cannot be decrypted without the key."

Say: *"This is the most important slide. CipherMind does not pretend. It cannot
break AES, so it says so — but it still points out the ECB-mode weakness."*

---

## 8. Bonus: generate a solve script

```bash
python3 main.py --once --save-script solve.py
```
Paste the multi-layer input again, then:
```bash
python3 solve.py
```
It prints the flag on its own.

Say: *"For a write-up, the tool writes a standalone Python script that anyone
can run to check the answer."*

---

## 9. Show the tests and benchmark (proof it works)

```bash
python3 -m unittest discover -s tests          # 149 tests pass
python3 benchmark/run_benchmark.py             # 93.4% solve rate
```

Say: *"149 unit tests pass, and a benchmark of 76 CTF-style challenges shows a
93.4% solve rate — 100% on encodings, multi-layer and weak RSA, and it correctly
refuses the strong keys it cannot break."*

---

## Likely questions and short answers

- **"How does it know when it's finished?"** A result is VERIFIED only when a
  flag pattern matches and re-running the whole chain reproduces the output.
- **"Why can't it break AES?"** Correct AES has no weakness to exploit; without
  the key it is mathematically infeasible. The tool reports that honestly.
- **"What does main.py do?"** It detects the input type (RSA, hash, or general
  ciphertext) and routes it to the right solver; the solving logic lives in
  separate modules.
- **"What's your weakest part?"** Repeating-key XOR recovery — the benchmark
  shows it, and I report it openly rather than hiding it.
```
