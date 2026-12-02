# P11. Benchmarking Post-Quantum Key Encapsulation in S3-Compatible Object Storage under Client Concurrency

- Authors: R. R. Lingala, K. G. Rao, P. Srujan, S. Manocha, V. Venkat
- Published: arXiv:2610.21457, 2026
- Year: 2026
- Type: Research paper (arXiv)
- Link: https://arxiv.org/abs/2610.21457
- Free PDF: https://arxiv.org/pdf/2610.21457
- Used for: Aditya (crypto + S3)

## What it says (in short)

- Tests ML-KEM-768 client-side encryption on S3-compatible storage against X25519 and RSA-4096.
- ML-KEM slowed things down only a little (about 4-5%) and only when the CPU was fully busy.
- The main cost is about 1 KB of extra stored data per object.

## How it relates to ExamVault

Very close to our setup (ML-KEM-768 + S3). Their 'about 1 KB extra per object' matches our 1,088-byte capsule.

## Where to cite it in our report / paper

Results comparison (our overhead vs theirs) and AWS S3 section.

## IEEE reference

R. R. Lingala, K. G. Rao, P. Srujan, S. Manocha, and V. Venkat, "Benchmarking Post-Quantum Key Encapsulation in S3-Compatible Object Storage under Client Concurrency," arXiv:2610.21457, 2026.
