# P17. Lightweight Tamper-Evident Log Integrity Verification for IoT Edge Environments: A Merkle-Tree Pipeline with Adaptive Chunking

- Authors: M. A. Yağız, F. Horasan, A. H. Yurttakal
- Published: arXiv:2605.00065, 2026
- Year: 2026
- Type: Research paper (arXiv)
- Link: https://arxiv.org/abs/2605.00065
- Free PDF: https://arxiv.org/pdf/2605.00065
- Used for: Harsh (blockchain) + Aditya (audit log)

## What it says (in short)

- Makes logs tamper-evident by putting batches of entries into a Merkle tree and keeping only the root.
- Proofs are small (about 1 KB) and checking is fast.
- Detected every tampering case in their tests (synthetic data).

## How it relates to ExamVault

Same method as our audit anchoring: batch log lines into a Merkle tree and store the root on the blockchain.

## Where to cite it in our report / paper

Methodology (audit anchoring) and results discussion.

## IEEE reference

M. A. Yağız, F. Horasan, and A. H. Yurttakal, "Lightweight Tamper-Evident Log Integrity Verification for IoT Edge Environments: A Merkle-Tree Pipeline with Adaptive Chunking," arXiv:2605.00065, 2026.
