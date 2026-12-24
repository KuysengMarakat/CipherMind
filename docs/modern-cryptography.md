# Modern cryptography and hashing in CipherMind

The AES and RSA modules provide analysis for educational examples.
The command line has a separate group of hash utilities.

## Hash functions and password hashing

MD5, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 produce fixed-length
digests. They are not encryption and cannot be decrypted. MD5 and SHA-1 are
included for compatibility, not recommended security use.

bcrypt and Argon2 are password-hashing schemes. They use salts and configurable
work factors. CipherMind can generate hashes, verify a supplied password, and
perform a bounded local wordlist audit. A failed wordlist audit does not prove
that a password is unrecoverable; it only means no tested word matched.

The normal interactive prompt also attempts a bounded dictionary audit for raw
MD5, NTLM, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 digests. It uses a small
common-candidate list followed by the bundled English dictionary. An optional
local wordlist can be provided with `--hash-wordlist` or `CIPHERMIND_WORDLIST`.
For bcrypt and Argon2, the automatic candidate budget is much smaller because
these algorithms are intentionally expensive to verify.

Hash-format identification is heuristic. For example, a 32-character
hexadecimal digest could be MD5 or NTLM; length alone cannot prove which one.
CipherMind tests each possible format against candidates and reports the
algorithm only when a candidate matches. Hashes are never decrypted.

## Commands

```bash
python3 main.py hash digest --algorithm sha256 --text "hello"
python3 main.py hash identify --value YOUR_HASH
python3 main.py hash password-hash --algorithm argon2
```

## Usage

Use only data you own or have permission to analyze. A format match
alone does not establish which algorithm produced a value.
