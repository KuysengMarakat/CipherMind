# CipherMind — Challenge Set for Self-Testing

Start the web page with `python3 backend/server.py`, open http://localhost:8000,
paste ONE input, press Solve, and compare with **Expected**.

## Easy

### Base32
```
INKEM63CMFZWKMZSL5UXGX3FMFZXS7I=
```
**Expected:** Solved: CTF{base32_is_easy} (1 step)

### Atbash
```
XGU{nriili_zokszyvg}
```
**Expected:** Solved: CTF{mirror_alphabet} (1 step)

## Medium

### Morse code
```
-- . . - / .- - / -- .. -.. -. .. --. .... -
```
**Expected:** Probably solved: MEET AT MIDNIGHT (no flag format, so not proven)

### Base64 twice, then hex
```
555446535232557a556d396a62565a7357444a3461475658566e6c6a4d546c72576c645764325a525054303d
```
**Expected:** Solved: CTF{three_layers_deep} (3 steps)

### Reversed Base64
```
=0XI0YjYfNHZyF2drNWYit3ZhxmZ
```
**Expected:** Solved: flag{backwards_b64!} (Reversed text, then Base64)

## Hard

### Caesar 11, hex, Base64, Base32 (4 layers)
```
JZDVKMCOKRKXQTRSJEZU2VDENBHGUWJSJV5FM3KOPJRTEWL2LJUE46SBGJGXUVTNJYZEKM2PKRRTATRSIUZU6VDENM======
```
**Expected:** Solved: CTF{four_layer_onion} (4 steps, ending with Caesar shift 11)

### ROT13 then gzip in Base64
```
H4sIAA3LC2sC/0suK0gKcA+uzi1LTi4qjM9LLIxPTUrPSy8qrAUAoR8fTxsAAAA=
```
**Expected:** Solved: picoCTF{zipped_and_rotated} (decompress, then ROT13)

### XOR with a 5-byte key (hex)
```
202d241e0a0c0b3d121b17113d042d101c011717172609000b1e
```
**Expected:** EXPECTED TO FAIL: Not solved. The key is 5 bytes but the prefix CTF{ only reveals 4.

### Vigenère paragraph (unknown key)
```
ahg kxkhcmovj oif dlv sawxgy jofow zuskni ru onn avhtjov ilpqbx jv tjkx ruyqxi ilafsrx ahg cxraiqx pfns yyyck sgo rfahkxk luuueec bnnowj ahgi oelw yriil tq vsfr
```
**Expected:** Probably solved: the paragraph, key HACKER (takes about 5 seconds)

### Substitution paragraph
```
ulc muumbhcoi lkv ulc gmydbl bsvci kdikvc md sgv rcmulco ocasou is ulmu mdwsdc ocmvkdz ulc iumuksd gszi rsygv icc dsulkdz ydyiymg ydgcii ulcw hdcr rlcoc us gssh
```
**Expected:** Probably solved: the paragraph, maybe with one letter wrong (statistical attack)

## Very hard

### Weak RSA, close primes (paste all 3 lines)
```
n = 97860009292649485248511977100907903272850793331350161899777416278085480084422805119631751434911672599913034387004873700097592784957574097691229771191528100311128208024845914256926685514760679052379706110740564680231047053623126901213450278684997384136794202255907422498048292566655046905214953855184475463691
e = 65537
c = 18469581122025154872309165607809795736101319471765127984294297517667381096992697038216044539829252215633672235328362019220433608667042414819108044165983636231339453372821282630179064371495082777976028920013490276687607404317227591855181350464623371393749979537077432673493797435212657704218769252469184090883
```
**Expected:** Solved: CTF{cl0se_pr1mes_br3ak_rsa} (Fermat factorisation)

## Limit

### AES (should say it can't be broken)
```
fdaf00cd8eeb5087271a5c8a1aab88eafdaf00cd8eeb5087271a5c8a1aab88eafdaf00cd8eeb5087271a5c8a1aab88eafdaf00cd8eeb5087271a5c8a1aab88eaa6153218f7176558c4c76382601809835ac55081a3ec7ad2a1771a582490b951
```
**Expected:** EXPECTED: Not solved, with a plain note that it looks like AES and needs the key

### Cipher between two encodings
```
44314554723275634d5445796f7939636f7939306e5449736f4a79784d546b7973443d3d
```
**Expected:** EXPECTED TO FAIL: Not solved (known limit of the search)
