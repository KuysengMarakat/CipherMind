# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Python standard-library web server (`backend/server.py`) serving plain HTML, CSS and
JavaScript. No framework, no build step, no npm packages. Runs locally (localhost) only.

## Users

CTF players, especially students still learning to recognise ciphers and encodings, who have
an unknown ciphertext and want the answer quickly. Secondary: the project supervisor and
teacher, who run the demo and inspect how results are found.

## Product Purpose

CipherMind automatically works out which transformations were applied to a CTF challenge, in
what order, and with which keys, then reports the answer, how it was found, and how certain it
is. Success: a user pastes a challenge and, without choosing anything, sees the answer and a
plain explanation of each method used, in order.

## Positioning

One input for every kind of challenge (encodings, classical ciphers, stacked layers, weak RSA,
hashes), with honest labels: VERIFIED only when a flag pattern matches and the whole chain is
re-run; it says plainly when something cannot be broken (correct AES, strong RSA).

## Operating Context

Used on a laptop during CTF practice and competitions, and shown live to a supervisor during a
project demo. Runs on the user's own machine; not deployed publicly.

## Capabilities and Constraints

- Encodings: Base64, Base32, Base58, Base85, hex, binary, octal, decimal, URL, HTML entities,
  Morse, reversal, gzip/zlib.
- Classical: Caesar/ROT13, Atbash, Affine, Vigenère, substitution, XOR (including a known flag
  prefix).
- Modern: weak-RSA checks (small exponent, close primes, shared prime), hash identification with
  a bounded dictionary check, AES/ECB detection. Correct AES/RSA are never "decrypted".
- Status labels: Verified, Partially verified, Unsolved.
- Known limits: very short Vigenère/substitution text, repeating-key XOR without a flag prefix,
  Vigenère, XOR or substitution hidden between two encodings. See "Future work" in README.
- One web surface: a simple paste-and-solve page.

## Brand Commitments

Name: CipherMind. Existing visual identity in `webapp/` (graphite ground, one periwinkle accent,
green/amber/coral status colours, Atkinson Hyperlegible fonts, rail-and-nodes brand mark). The
owner wants interfaces that are very simple and uncluttered, in plain words.

## Evidence on Hand

- Benchmark: `benchmark/results.md` (123 challenges, 87 generated and 36 hand-written, including weak RSA and hashes; all 123 solved, and the runner records the reason for any failure).
- Tests: `tests/` (automated unit tests).
- Sample challenges: the "Try an example" list in `webapp/app.js`.
No user testimonials or external usage data exist; do not invent them.

## Product Principles

1. The user pastes; the tool decides. Never ask the user to pick a cipher.
2. Show the answer first, then how it was found, in order, in plain words.
3. Hide the machinery: no scores, entropy or internals on the default page.
4. Be honest: say "not solved" or "cannot be broken without the key" rather than guess.

## Accessibility & Inclusion

Readable fonts (Atkinson Hyperlegible), keyboard-operable controls, visible focus, sufficient
contrast, reduced-motion respected. English UI; many users are non-native English readers, so
copy stays short and plain.
