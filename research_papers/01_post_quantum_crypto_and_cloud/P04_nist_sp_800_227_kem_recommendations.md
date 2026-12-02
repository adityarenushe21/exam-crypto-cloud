# P04. Recommendations for Key-Encapsulation Mechanisms (NIST SP 800-227)

- Authors: G. Alagic, E. Barker, L. Chen, D. Moody, A. Robinson, H. Silberg, N. Waller
- Published: NIST Special Publication 800-227, September 2025
- Year: 2025
- Type: Guideline (NIST)
- Link: https://csrc.nist.gov/pubs/sp/800/227/final
- Free PDF: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf
- Used for: Aditya (crypto)

## What it says (in short)

- Explains what a key-encapsulation mechanism (KEM) is and what properties it has.
- Describes where KEMs are used.
- Gives guidance on implementing and using KEMs securely.

## How it relates to ExamVault

Supports how we use ML-KEM inside a bigger design (ML-KEM -> HKDF -> AES-256-GCM) instead of using it on its own.

## Where to cite it in our report / paper

Methodology section (the KEM-DEM / hybrid encryption design).

## IEEE reference

G. Alagic et al., "Recommendations for Key-Encapsulation Mechanisms," NIST SP 800-227, Sept. 2025, doi: 10.6028/NIST.SP.800-227.
