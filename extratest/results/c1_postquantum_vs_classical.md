# Comparison 1: post-quantum vs classical public-key algorithms

Measured on Linux x86_64, Python 3.13.18, cryptography 50.0.1 (OpenSSL 4.0.2 25 Aug 2026). Times are the **median** of 50 runs (5 for RSA key generation), in milliseconds.

## A. Key exchange / key wrapping (protects the 32-byte paper key)

| Algorithm | Public key (bytes) | Ciphertext / capsule (bytes) | Key generation (ms) | Encapsulate / wrap (ms) | Decapsulate / unwrap (ms) | Safe against quantum computers? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **ML-KEM-768** (ours) | 1184 | 1088 | 0.086 | 0.020 | 0.031 | **Yes** (lattice, FIPS 203) |
| X25519 (ECDH) | 32 | 32 | 0.032 | 0.064 | 0.034 | No (Shor's algorithm) |
| RSA-3072 OAEP | 422 | 384 | 248.7 | 0.040 | 0.962 | No (Shor's algorithm) |

## B. Digital signatures (protect the manifest and every audit event)

| Algorithm | Public key (bytes) | Signature (bytes) | Key generation (ms) | Sign (ms) | Verify (ms) | Safe against quantum computers? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **ML-DSA-65** (ours) | 1952 | 3309 | 0.173 | 0.645 | 0.153 | **Yes** (lattice, FIPS 204) |
| Ed25519 | 32 | 64 | 0.029 | 0.031 | 0.095 | No (Shor's algorithm) |
| ECDSA P-256 | 91 | 71 | 0.013 | 0.024 | 0.069 | No (Shor's algorithm) |
| RSA-3072 PSS | 422 | 384 | (see above) | 0.866 | 0.047 | No (Shor's algorithm) |

## What this shows

1. **Only ML-KEM-768 and ML-DSA-65 are safe against a future quantum computer.** RSA, X25519, ECDSA and Ed25519
   would all be broken by Shor's algorithm, and an attacker can store our encrypted papers today and break
   them later ("harvest now, decrypt later").
2. **The price is mainly size.** The ML-KEM capsule is 1,088 bytes and the ML-DSA signature 3,309 bytes,
   against 32-384 bytes for the classical algorithms. Per paper that is about 4.4 KB in total, which is
   under 1 % of a 500 KB PDF.
3. **Speed is comparable.** Every ML-KEM and ML-DSA operation takes around a millisecond or less here.
   Elliptic-curve algorithms are somewhat faster; RSA-3072 key generation and RSA private-key operations are
   slower. Post-quantum protection adds no noticeable delay to uploading or releasing a paper.
4. Exact milliseconds depend on the machine; run the script again to measure your own. Sizes never change.
