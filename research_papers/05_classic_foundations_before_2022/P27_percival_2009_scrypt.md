# P27. Stronger Key Derivation via Sequential Memory-Hard Functions

- Authors: C. Percival
- Published: BSDCan 2009
- Year: 2009
- Type: Conference paper (BSDCan)
- Link: https://www.tarsnap.com/scrypt.html
- Free PDF: https://www.tarsnap.com/scrypt/scrypt.pdf
- Used for: Aditya (key files) + Nayan (passwords)

## What it says (in short)

- Introduces scrypt, a password-based key derivation function.
- Makes each guess need a lot of memory, so GPUs and special chips lose their advantage.
- Compares the cost of cracking scrypt with older methods like PBKDF2.

## How it relates to ExamVault

We use scrypt for login passwords (Nayan) and for protecting the private key files (Aditya).

## Where to cite it in our report / paper

Algorithms section (scrypt).

## IEEE reference

C. Percival, "Stronger Key Derivation via Sequential Memory-Hard Functions," presented at BSDCan, Ottawa, Canada, 2009.
