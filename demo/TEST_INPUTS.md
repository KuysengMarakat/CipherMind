# CipherMind — Self-Test Sheet

How to test: run `python3 main.py`, paste ONE input from a box below, press Enter,
and compare with **Expected**. Type `exit` to quit. Every input here was checked and passes.

## Encoding

### Base64
Paste:
```
Q1RGe2NpcGhlcl90ZXN0X2ZsYWd9
```
Expected: `CTF{cipher_test_flag}`

### Base32
Paste:
```
INKEM63DNFYGQZLSL52GK43UL5TGYYLHPU======
```
Expected: `CTF{cipher_test_flag}`

### Base58
Paste:
```
598ZHGxNAoc7drKTrrqoeSZdSBd2L
```
Expected: `CTF{cipher_test_flag}`

### Base85
Paste:
```
LsUk4V`*?`WpZD1Wpi|2W^7?+eE
```
Expected: `CTF{cipher_test_flag}`

### Hexadecimal
Paste:
```
4354467b6369706865725f746573745f666c61677d
```
Expected: `CTF{cipher_test_flag}`

### Binary
Paste:
```
01000011 01010100 01000110 01111011 01100011 01101001 01110000 01101000 01100101 01110010 01011111 01110100 01100101 01110011 01110100 01011111 01100110 01101100 01100001 01100111 01111101
```
Expected: `CTF{cipher_test_flag}`

### Octal
Paste:
```
103 124 106 173 143 151 160 150 145 162 137 164 145 163 164 137 146 154 141 147 175
```
Expected: `CTF{cipher_test_flag}`

### Decimal
Paste:
```
67 84 70 123 99 105 112 104 101 114 95 116 101 115 116 95 102 108 97 103 125
```
Expected: `CTF{cipher_test_flag}`

### URL encoding
Paste:
```
%43%54%46%7B%63%69%70%68%65%72%5F%74%65%73%74%5F%66%6C%61%67%7D
```
Expected: `CTF{cipher_test_flag}`

### HTML entities
Paste:
```
&#67;&#84;&#70;&#123;&#99;&#105;&#112;&#104;&#101;&#114;&#95;&#116;&#101;&#115;&#116;&#95;&#102;&#108;&#97;&#103;&#125;
```
Expected: `CTF{cipher_test_flag}`

### Morse code
Paste:
```
.... . .-.. .-.. --- / .-- --- .-. .-.. -..
```
Expected: `HELLO WORLD`

### Reverse
Paste:
```
}galf_tset_rehpic{FTC
```
Expected: `CTF{cipher_test_flag}`

### Base64 + gzip
Paste:
```
H4sIAGu4C2sC/3MOcatOzizISC2KL0ktLolPy0lMrwUAitPc+BUAAAA=
```
Expected: `CTF{cipher_test_flag}`

### Hex + zlib
Paste:
```
789c730e71ab4ece2cc8482d8a2f492d2e894fcb494caf0500591c0869
```
Expected: `CTF{cipher_test_flag}`

## Classical

### Caesar
Paste:
```
JAM{jpwoly_alza_mshn}
```
Expected: `CTF{cipher_test_flag}`

### ROT13
Paste:
```
PGS{pvcure_grfg_synt}
```
Expected: `CTF{cipher_test_flag}`

### Atbash
Paste:
```
XGU{xrksvi_gvhg_uozt}
```
Expected: `CTF{cipher_test_flag}`

### Affine
Paste:
```
SZH{swfrcp_zcuz_hlim}
```
Expected: `CTF{cipher_test_flag}`

### Vigenere
Paste:
```
uvagxhyvcglr aw vyi ijeekmvw epu wmmha fj mwgjemjmiu wsk kielvx usodygagckmhf mp klx hvgjigui qw ewnitjekaiu
```
Expected: the English sentence: `cryptography is the practice and study of ...`

### Substitution
Paste:
```
eknhzgukqhin ol zit hkqezoet qfr lzxrn gy zteifojxtl ygk ltexkt egddxfoeqzogf of zit hktltfet gy qrctklqkotl
```
Expected: the English sentence: `cryptography is the practice and study of ...`

### XOR (key 'key')
Paste:
```
28313f101d16193a12050a0e053a0907041005111c131104
```
Expected: `CTF{xor_known_plaintext}`

## Multi-layer

### Hex > Base64 > ROT13 (proposal)
Paste:
```
5545645465336b3062444e6c4e563877633139774d48457a66513d3d
```
Expected: `CTF{l4y3r5_0f_c0d3}`

### Caesar > Hex > Base64
Paste:
```
NDg1OTRiN2I2ODZlNzU2ZDZhNzc1Zjc5NmE3ODc5NWY2YjcxNjY2Yzdk
```
Expected: `CTF{cipher_test_flag}`

### Atbash > Base32
Paste:
```
LBDVK63YOJVXG5TJL5TXM2DHL52W66TUPU======
```
Expected: `CTF{cipher_test_flag}`

### Base64 > Base64
Paste:
```
UTFSR2UyTnBjR2hsY2w5MFpYTjBYMlpzWVdkOQ==
```
Expected: `CTF{cipher_test_flag}`

### Base64 > Reverse
Paste:
```
==Qf0YjYfV2cyVmdlJ3eGR1Q
```
Expected: `CTF{reverse_b64}`

## Modern crypto

### Weak RSA (small e)
Paste all 3 lines of `demo/rsa_challenge.txt` (n, e, c), or run:
```
python3 main.py demo/rsa_challenge.txt
```
Expected: `CTF{w3ak_rsa_sm4ll_e}`, STATUS: VERIFIED

### Hash (MD5)
Paste:
```
5d41402abc4b2a76b9719d911017c592
```
Expected: recovered value `hello`

### AES (honest limit)
Run:
```
python3 main.py demo/aes_ecb.txt
```
Expected: STATUS UNSOLVED, plus “multiple of 16 … AES”, “ECB mode” and
“cannot be decrypted without the key”. This is the correct, honest answer.

## Known limits (these are expected to fail)

- Very short text (under ~30 letters) for Vigenère or substitution.
- Repeating-key XOR on English text without a flag prefix.
- A cipher hidden between two encodings when the middle layer also looks like Base64.
- Reversed Base64 without `=` padding (it still looks like normal Base64).
