# Comparison 2: symmetric ciphers, hashes and password hashing

Measured on Linux x86_64, Python 3.13.18, cryptography 50.0.1 (OpenSSL 4.0.2 25 Aug 2026). Median times; the test data is a 2 MB random file (about the size of a question paper PDF).

## A. Symmetric encryption of the paper (DEM)

| Cipher | Key (bits) | Encrypt 2 MB (ms) | Encrypt speed (MB/s) | Decrypt 2 MB (ms) | Size overhead (bytes) | Strength against Grover (quantum) |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **AES-256-GCM** (ours) | 256 | 0.29 | 7,239 | 0.27 | 16 | ~128-bit (still safe) |
| AES-128-GCM | 128 | 0.28 | 7,218 | 0.28 | 16 | ~64-bit (too weak long-term) |
| ChaCha20-Poly1305 | 256 | 0.71 | 2,823 | 0.75 | 16 | ~128-bit (still safe) |

**Why AES-256-GCM:** it is the NIST standard, every CPU has AES hardware instructions (so it is extremely fast),
the 16-byte tag detects any change, and the 256-bit key keeps about 128-bit strength even against Grover's
quantum search. AES-128 would fall to about 64-bit strength. ChaCha20-Poly1305 is equally secure and is a good
choice on devices without AES hardware.

## B. Hash function for the fingerprint

| Hash | Output (bits) | Hash 2 MB (ms) | Speed (MB/s) | Avalanche (bits changed, ideal 50 %) | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| **SHA3-256** (ours) | 256 | 4.42 | 452 | 50.1 % | NIST FIPS 202, sponge, no length-extension |
| SHA-256 | 256 | 1.34 | 1,495 | 49.9 % | NIST FIPS 180-4, older Merkle-Damgard design |
| BLAKE2b-256 | 256 | 2.97 | 674 | 50.2 % | fast, not a NIST standard |
| MD5 (broken) | 128 | 2.95 | 677 | 50.1 % | collisions found in seconds: never use |

**Why SHA3-256:** a current NIST standard with a completely different internal design from SHA-2 (a "sponge"), so a
future weakness in SHA-2 would not affect it, and it has no length-extension weakness. It is slower than SHA-256
or BLAKE2 in software, but hashing a 2 MB paper still takes only milliseconds. All good hashes show the ideal
~50 % avalanche; the difference is security margin and standardisation, not output quality.

## C. Password and passphrase hashing (attacker's view)

| Method | Time per guess (ms) | Guesses per second per core | Memory per guess | Time to try every 8-character a-z A-Z 0-9 password, 1 core |
| --- | ---: | ---: | --- | ---: |
| SHA-256 (no salt, fast) | 0.0004 | 2,633,311 | ~0 | 3 years |
| PBKDF2-SHA256, 100,000 rounds | 15.1525 | 66 | ~0 | 104,909 years |
| **scrypt N=2^14, r=8** (ours, logins) | 33.2583 | 30 | 16 MB | 230,265 years |
| **scrypt N=2^15, r=8** (ours, key files) | 70.3571 | 14 | 32 MB | 487,119 years |

**Why scrypt:** a plain fast hash lets an attacker test millions of guesses per second per core (billions on a GPU).
scrypt makes each guess take tens of milliseconds AND need 16-32 MB of memory, which also removes most of the
advantage of GPUs and custom chips. PBKDF2 is slow in time but needs almost no memory, so GPUs still help the
attacker a lot. (Real attackers use many cores and GPUs, so the absolute years shrink, but the RATIO between the
rows is what matters.)
