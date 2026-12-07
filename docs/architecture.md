# CipherMind — Project Guide

A map of the code for reviewers: what each folder does, how a challenge
flows through the system, and where to start reading.

## Where to start reading

| If you want to see… | Open |
|---|---|
| How an input is routed (RSA, hash, or general search) | `main.py` → `analyze_once()` |
| The multi-layer search engine | `core/search.py` → `run_search()` |
| How plugins are chosen for an input | `candidates/candidate_generation.py` |
| The plugin interface (detect / apply / cost / explain) | `plugins/base.py` |
| How "is this English?" is scored | `scoring/scorer.py` |
| VERIFIED / PARTIALLY VERIFIED / UNSOLVED rules | `validation/status.py` |
| Weak-RSA checks | `modern/rsa_checks.py`, `modern/rsa_solver.py` |
| The number theory used by RSA and Affine | `maths/number_theory.py` |
| How to add a new plugin | `docs/plugin-developer-guide.md` |
| The simple web page and its server | `webapp/`, `backend/simple_api.py`, `backend/server.py` |
| Measured results | `benchmark/results.md` |

## How a challenge flows through the system

```
 input (paste, file, or browser)
   │
   ▼
 main.py  analyze_once()            ── router: decides the type
   ├─ has n, e, c?           → modern/rsa_solver.py   (weak-RSA checks)
   ├─ bcrypt / Argon2?       → modern/hash_cracking.py (dictionary check)
   ├─ hex of hash length?    → decode first; readable → data, else hash check
   └─ anything else          → core/search.py
                                 │  repeat until solved or out of budget:
                                 ├─ input_intelligence/  profile the data
                                 ├─ candidates/          pick fitting plugins
                                 ├─ plugins/             apply each step
                                 ├─ scoring/             judge the result
                                 └─ beam: keep the best states
   ▼
 validation/status.py               ── label the result
   ▼
 output: chain of steps + result + status (+ optional solve script)
   └─ unsolved and random-looking → modern/encryption_hint.py (AES / ECB note)
```

## Folders

### Core engine
| Folder | Purpose | Key files |
|---|---|---|
| `core/` | The search engine and data models | `search.py` (beam search), `pipeline.py` (single pass), `models.py` |
| `candidates/` | Decides which plugins fit the current data | `candidate_generation.py` |
| `input_intelligence/` | Profiles input: length, character set, entropy, formats, file signatures | `analyzer.py`, `format_detector.py`, `input_stats.py` |
| `scoring/` | Judges how English-like a result is | `scorer.py`, `word_score.py`, `quadgram_score.py`, `entropy_score.py`, `plaintext_detection.py` |
| `validation/` | Input limits and the three status labels | `status.py`, `input.py` |

### Operations
| Folder | Purpose | Key files |
|---|---|---|
| `plugins/` | One small class per transformation; all registered in `registry.py` | `base.py` (interface), `registry.py`, one file per encoding/cipher/attack |
| `decoders/` | Encoding helpers used by plugins | `base58_decoder.py`, `extra_decoders.py` |
| `classical/` | Classical cipher maths and attacks | Caesar, Atbash, Affine, Vigenère (Kasiski, index of coincidence, hill climbing), substitution (hill climbing), XOR (Hamming distance, known-plaintext) |
| `modern/` | Modern-crypto analysis **and** a separate key-based toolbox | Analysis: `rsa_solver.py`, `rsa_checks.py`, `aes_checks.py`, `encryption_hint.py`, `hash_identifier.py`, `hash_cracking.py`. Toolbox (`crypto`/`hash` commands): `aes.py`, `rsa.py`, `legacy_des.py`, `diffie_hellman.py`, `ecc.py`, `hashing.py`, `cli.py` |
| `maths/` | Number-theory helpers shared by the cipher code | `number_theory.py`: extended GCD, modular inverse, Chinese remainder theorem, exact integer root |

### Output and interfaces
| Folder / file | Purpose |
|---|---|
| `main.py` | Command-line interface and input router |
| `reporting/` | `solve_script.py` writes a standalone Python solve script |
| `webapp/` | Web page (at `/`): paste a challenge, see the answer and each method used, in order. Plain HTML, CSS and JavaScript; no build step |
| `backend/` | Standard-library web server: `server.py` serves the page, `POST /api/solve` and `/health`; `simple_api.py` turns engine results into plain-language JSON |

### Evidence and documentation
| Folder | Purpose |
|---|---|
| `tests/` | Automated unit tests (`python3 -m unittest discover -s tests`) |
| `benchmark/` | Generated and hand-written challenge sets, runner, and results (solve rate by category and source, with a reason for each failure) |
| `docs/` | This guide, the plugin developer guide, the final report, and notes on modern cryptography |
| `scripts/manual_checks/` | Older print-style check scripts, kept for reference (not part of the tests) |
| `data/` | English quadgram and word lists used for scoring |

## Design rules followed in the code

- **Plugins only implement one interface.** The search engine never needs to know
  how a cipher works; adding a cipher means adding one plugin and registering it.
- **Modern crypto is never "decrypted" without a key.** The engine only checks
  for documented weaknesses and reports correct AES/RSA as unsolved.
- **A result is VERIFIED only with proof:** a flag-pattern match plus a successful
  re-run of the whole chain (or, for RSA, re-encryption back to `c`).
