# P01. FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard

- Authors: National Institute of Standards and Technology (NIST)
- Published: NIST FIPS 203, August 2024
- Year: 2024
- Type: Standard (NIST)
- Link: https://csrc.nist.gov/pubs/fips/203/final
- Free PDF: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
- Used for: Aditya (crypto)

## What it says (in short)

- The official standard for ML-KEM (the algorithm that came from CRYSTALS-Kyber).
- Defines three sizes: ML-KEM-512, 768 and 1024, with exact key and ciphertext sizes.
- Gives the exact steps for key generation, encapsulation and decapsulation.

## How it relates to ExamVault

This is the algorithm we use to protect each paper's key (ML-KEM-768). The 1,088-byte capsule size in our project comes from this standard.

## Where to cite it in our report / paper

Algorithms section (ML-KEM), and to show we follow an approved standard, not a home-made scheme.

## IEEE reference

National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," FIPS 203, Aug. 2024, doi: 10.6028/NIST.FIPS.203.
