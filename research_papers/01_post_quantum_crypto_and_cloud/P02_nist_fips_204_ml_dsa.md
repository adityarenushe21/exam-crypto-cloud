# P02. FIPS 204: Module-Lattice-Based Digital Signature Standard

- Authors: National Institute of Standards and Technology (NIST)
- Published: NIST FIPS 204, August 2024
- Year: 2024
- Type: Standard (NIST)
- Link: https://csrc.nist.gov/pubs/fips/204/final
- Free PDF: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
- Used for: Aditya (crypto)

## What it says (in short)

- The official standard for ML-DSA (the algorithm that came from CRYSTALS-Dilithium).
- Defines ML-DSA-44, 65 and 87 and their key and signature sizes.
- Supports a 'context string' so a signature made for one purpose cannot be reused for another.

## How it relates to ExamVault

We sign every manifest and audit event with ML-DSA-65 and use a context string. The 3,309-byte signature size comes from this standard.

## Where to cite it in our report / paper

Algorithms section (ML-DSA) and the design of signed manifests.

## IEEE reference

National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard," FIPS 204, Aug. 2024, doi: 10.6028/NIST.FIPS.204.
