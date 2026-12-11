# P08. X-Wing: The Hybrid KEM You've Been Looking For

- Authors: M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan
- Published: IACR Communications in Cryptology / Cryptology ePrint Archive 2024/039
- Year: 2024
- Type: Research paper (IACR)
- Link: https://eprint.iacr.org/2024/039
- Free PDF: https://eprint.iacr.org/2024/039.pdf
- Used for: Aditya (crypto)

## What it says (in short)

- Combines classical X25519 with post-quantum ML-KEM-768 into one 'hybrid' KEM.
- Proves it stays secure if either of the two parts stays secure.
- Uses SHA3-256 to combine the two secrets.

## How it relates to ExamVault

A possible future improvement: we use ML-KEM-768 alone; X-Wing shows how to add X25519 as a safety net.

## Where to cite it in our report / paper

Future scope, and comparison with our design.

## IEEE reference

M. Barbosa et al., "X-Wing: The Hybrid KEM You've Been Looking For," IACR Communications in Cryptology, 2024. [Online]. Available: Cryptology ePrint Archive, Paper 2024/039.
