# CipherMind benchmark results

Challenges: 112.  Solved: 109 (97.3%).

## By category

| Category | Solved | Total | Solve rate | Avg time (s) |
|----------|-------:|------:|-----------:|-------------:|
| classical | 31 | 31 | 100% | 0.87 |
| encoding | 44 | 44 | 100% | 0.06 |
| multi_layer | 21 | 24 | 88% | 0.04 |
| not_breakable (success = correctly NOT solved) | 2 | 2 | 100% | 0.02 |
| rsa | 9 | 9 | 100% | 0.07 |
| rsa_strong (success = correctly NOT solved) | 2 | 2 | 100% | 0.05 |

## By source

| Source | Solved | Total | Solve rate | Avg time (s) |
|----------|-------:|------:|-----------:|-------------:|
| generated | 76 | 76 | 100% | 0.21 |
| handwritten | 33 | 36 | 92% | 0.44 |

`generated` challenges are made by a seeded random generator. `handwritten` challenges are a fixed set written by the project team.

## Unsolved challenges

| ID | Cipher | Why it was not solved |
|----|--------|-----------------------|
| H27 | reverse -> base64 | answer not found; search stopped: no further candidates after 1 states; best lead: Base64 |
| H33 | base64 -> caesar -> base64 | answer not found; search stopped: no further candidates after 2 states; best lead: Base64 |
| H34 | hex -> atbash -> base32 | answer not found; search stopped: no further candidates after 347 states; best lead: Hexadecimal |

## Notes

Success = the expected plaintext or flag was recovered. For long English texts a 95%+ character match counts as solved.

In 96 of the 96 solved search challenges the right answer was the first result shown.
