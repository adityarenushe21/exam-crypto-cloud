# Comparison report

Generated 2026-12-02 03:09 UTC on Linux x86_64, Python 3.13.18 by `python extratest/run_comparisons.py`. Every number below was measured or computed by the scripts in `extratest/comparisons/`; run them again to reproduce.

## Contents

- [Comparison 1: post-quantum vs classical public-key algorithms](results/c1_postquantum_vs_classical.md)
- [Comparison 2: symmetric ciphers, hashes and password hashing](results/c2_ciphers_hashes_passwords.md)
- [Comparison 3: attack matrix against the real ExamVault code](results/c3_attack_matrix_real_code.md)
- [Comparison 4: ablation of the release checks](results/c4_release_checks_ablation.md)
- [Comparison 5: AI detectors, fusion methods, thresholds, fairness](results/c5_ai_detectors_and_fusion.md)
- [Comparison 6: custodian thresholds and audit anchoring](results/c6_thresholds_and_anchoring.md)

---

## Comparison 1: post-quantum vs classical public-key algorithms

Measured on Linux x86_64, Python 3.13.18, cryptography 50.0.1 (OpenSSL 4.0.2 25 Aug 2026). Times are the **median** of 50 runs (5 for RSA key generation), in milliseconds.

### A. Key exchange / key wrapping (protects the 32-byte paper key)

| Algorithm | Public key (bytes) | Ciphertext / capsule (bytes) | Key generation (ms) | Encapsulate / wrap (ms) | Decapsulate / unwrap (ms) | Safe against quantum computers? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **ML-KEM-768** (ours) | 1184 | 1088 | 0.086 | 0.020 | 0.031 | **Yes** (lattice, FIPS 203) |
| X25519 (ECDH) | 32 | 32 | 0.032 | 0.064 | 0.034 | No (Shor's algorithm) |
| RSA-3072 OAEP | 422 | 384 | 248.7 | 0.040 | 0.962 | No (Shor's algorithm) |

### B. Digital signatures (protect the manifest and every audit event)

| Algorithm | Public key (bytes) | Signature (bytes) | Key generation (ms) | Sign (ms) | Verify (ms) | Safe against quantum computers? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **ML-DSA-65** (ours) | 1952 | 3309 | 0.173 | 0.645 | 0.153 | **Yes** (lattice, FIPS 204) |
| Ed25519 | 32 | 64 | 0.029 | 0.031 | 0.095 | No (Shor's algorithm) |
| ECDSA P-256 | 91 | 71 | 0.013 | 0.024 | 0.069 | No (Shor's algorithm) |
| RSA-3072 PSS | 422 | 384 | (see above) | 0.866 | 0.047 | No (Shor's algorithm) |

### What this shows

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

---

## Comparison 2: symmetric ciphers, hashes and password hashing

Measured on Linux x86_64, Python 3.13.18, cryptography 50.0.1 (OpenSSL 4.0.2 25 Aug 2026). Median times; the test data is a 2 MB random file (about the size of a question paper PDF).

### A. Symmetric encryption of the paper (DEM)

| Cipher | Key (bits) | Encrypt 2 MB (ms) | Encrypt speed (MB/s) | Decrypt 2 MB (ms) | Size overhead (bytes) | Strength against Grover (quantum) |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **AES-256-GCM** (ours) | 256 | 0.29 | 7,239 | 0.27 | 16 | ~128-bit (still safe) |
| AES-128-GCM | 128 | 0.28 | 7,218 | 0.28 | 16 | ~64-bit (too weak long-term) |
| ChaCha20-Poly1305 | 256 | 0.71 | 2,823 | 0.75 | 16 | ~128-bit (still safe) |

**Why AES-256-GCM:** it is the NIST standard, every CPU has AES hardware instructions (so it is extremely fast),
the 16-byte tag detects any change, and the 256-bit key keeps about 128-bit strength even against Grover's
quantum search. AES-128 would fall to about 64-bit strength. ChaCha20-Poly1305 is equally secure and is a good
choice on devices without AES hardware.

### B. Hash function for the fingerprint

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

### C. Password and passphrase hashing (attacker's view)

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

---

## Comparison 3: attack matrix against the real ExamVault code

Every row is a separate, fresh run of the **real** `aditya/examcrypto` code: `PaperService.release` with real
ML-KEM-768 / ML-DSA-65 keys, write-once storage, the signed audit log, and `MockBlockchain` (which follows the
same rules as Harsh's `ExamVault.sol`: time lock, 3-of-5 approvals, freeze). Paper CS301 opens at 10:00 IST.

| Attack | Result (reason code) | Plaintext returned? | Defence that stopped it | Written to signed audit log |
| --- | --- | --- | --- | --- |
| Control: correct release at 10:01 after 3 of 5 approvals | `RELEASED` | **yes (correct)** | - | RELEASE_REQUEST / SUCCESS |
| Release at 09:40 (before exam time) | `RELEASE_TIME_NOT_REACHED` | no | Time lock (signed release time) | RELEASE_REQUEST / DENIED / RELEASE_TIME_NOT_REACHED |
| Release at 10:01, no custodian approvals | `CHAIN_NOT_RELEASED` | no | Blockchain: 3-of-5 rule | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Release at 10:01, only 2 of 5 approvals | `CHAIN_NOT_RELEASED` | no | Blockchain: 3-of-5 rule | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Release of a paper frozen by custodians | `CHAIN_PAPER_BLOCKED` | no | Blockchain: freeze | RELEASE_REQUEST / DENIED / CHAIN_PAPER_BLOCKED |
| Exam authority (uploader) clicks Release | `ROLE_NOT_ALLOWED` | no | Role-based access | RELEASE_REQUEST / DENIED / ROLE_NOT_ALLOWED |
| Administrator clicks Release | `ROLE_NOT_ALLOWED` | no | Role-based access | RELEASE_REQUEST / DENIED / ROLE_NOT_ALLOWED |
| Rohan swaps the encrypted file in storage | `CIPHERTEXT_DIGEST_MISMATCH` | no | SHA3-256 fingerprint | RELEASE_REQUEST / FAILED / CIPHERTEXT_DIGEST_MISMATCH |
| Rohan edits the release time in the manifest | `SIGNATURE_INVALID` | no | ML-DSA-65 signature | RELEASE_REQUEST / FAILED / SIGNATURE_INVALID |
| Rohan signs a manifest with his own key | `UNTRUSTED_SIGNER` | no | Pinned signer key | RELEASE_REQUEST / FAILED / UNTRUSTED_SIGNER |
| Insider with the REAL signing key moves the time earlier | `CHAIN_NOT_RELEASED` | no | Blockchain record (time) + AES-GCM AAD | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Insider with the REAL signing key swaps file and re-signs | `CHAIN_RECORD_MISMATCH` | no | Blockchain record (fingerprint) | RELEASE_REQUEST / FAILED / CHAIN_RECORD_MISMATCH |
| Paper not registered on the blockchain | `CHAIN_UNKNOWN_PAPER` | no | Blockchain record | RELEASE_REQUEST / FAILED / CHAIN_UNKNOWN_PAPER |
| Rohan has the file but not the release private key | `WRONG_RECIPIENT_KEY` | no | ML-KEM-768 (only the right private key opens it) | RELEASE_REQUEST / FAILED / WRONG_RECIPIENT_KEY |

### Result

- **13 of 13 attacks refused, 0 leaked any plaintext.** The control row shows the
  same code does release the paper when everything is correct, so the refusals are not a broken system.
- **Defence in depth:** the two insider rows assume Rohan has stolen the real authority signing key, so the
  signature check passes. The blockchain record still stops him, because the on-chain fingerprint and release
  time were written when the paper was sealed and cannot be changed.
- **Every refusal is logged** with its reason code in the hash-chained, ML-DSA-signed audit log, where the AI
  module counts it (for example `RELEASE_TIME_NOT_REACHED` feeds the EARLY_RELEASE_PROBING rule).

---

## Comparison 4: ablation of the release checks

Paper CS301 opens at 10:00 IST. Eight attacks are run against the release logic with real post-quantum keys.
"LEAK" = the real paper came out when it should not; "FAKE" = a wrong or forged paper was accepted as genuine.
Control check: a correct release at 10:01 with 3 approvals gives **the real paper**.

### A. Which single check can stop each attack on its own?

| Attack | 1 Signer | 2 Signature | 3 Fingerprint | 4 Time | 5 Chain record | 6 3-of-5 | 7 AES-GCM tag | Layers that stop it |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| A1 Open at 09:40, chain still Sealed | · | · | · | ✅ | ✅ | ✅ | · | 3 |
| A2 Open at 10:01, no approvals yet | · | · | · | · | ✅ | ✅ | · | 2 |
| A3 Open at 10:01, only 2 approvals (chain says Released by mistake) | · | · | · | · | · | ✅ | · | 1 |
| A4 Swap/corrupt the stored file | · | · | ✅ | · | · | · | ✅ | 2 |
| A5 Edit release time to 09:30, open at 09:40 | · | ✅ | · | · | ✅ | ✅ | ✅ | 4 |
| A6 Outsider replaces paper with own fake, signs with own key | ✅ | ✅ | · | · | ✅ | · | · | 3 |
| A7 Insider (real signing key) replaces paper with a fake | · | · | · | · | ✅ | · | · | 1 |
| A8 Insider (real signing key) moves time to 09:30, opens 09:40 | · | · | · | · | ✅ | ✅ | ✅ | 3 |

### B. Ablation: switch off ONE check and run all eight attacks again

| Configuration | Attacks refused | Attacks that now succeed (what happens) |
| --- | --- | --- |
| **none (full system)** | 8/8 | - |
| without 1 Signer | 8/8 | - |
| without 2 Signature | 8/8 | - |
| without 3 Fingerprint | 8/8 | - |
| without 4 Time | 8/8 | - |
| without 5 Chain record | 7/8 | A7 (FAKE) |
| without 6 3-of-5 | 7/8 | A3 (LEAK) |
| without 7 AES-GCM tag | 8/8 | - |

### C. Switch off TWO checks at once

Of the 21 possible pairs, **12** let at least one attack through:

| Checks removed | Attacks that now succeed |
| --- | --- |
| 1 Signer + 5 Chain record | A7 (FAKE) |
| 1 Signer + 6 3-of-5 | A3 (LEAK) |
| 2 Signature + 5 Chain record | A7 (FAKE) |
| 2 Signature + 6 3-of-5 | A3 (LEAK) |
| 3 Fingerprint + 5 Chain record | A7 (FAKE) |
| 3 Fingerprint + 6 3-of-5 | A3 (LEAK) |
| 3 Fingerprint + 7 AES-GCM tag | A4 (FAKE) |
| 4 Time + 5 Chain record | A7 (FAKE) |
| 4 Time + 6 3-of-5 | A3 (LEAK) |
| 5 Chain record + 6 3-of-5 | A2 (LEAK), A3 (LEAK), A7 (FAKE) |
| 5 Chain record + 7 AES-GCM tag | A7 (FAKE) |
| 6 3-of-5 + 7 AES-GCM tag | A3 (LEAK) |

Most of these pairs contain check 5 or 6, which already have no backup for A7 and A3. Among the pairs that
contain neither, only **3 Fingerprint + 7 AES-GCM tag**
lets an attack through.

### What this shows (honest reading of the tables)

1. **With all checks on, all 8 attacks are refused**, and the correct release still works (control).
2. **The checks overlap on purpose.** Removing any ONE of checks 1, 2, 3, 4 or 7 still refuses all 8 attacks,
   because each of those attacks is also caught by another layer (table A). A single bug or misconfiguration
   therefore does not open the paper. Table C shows where the overlap ends: certain PAIRS of missing checks do
   let attacks through.
3. **Two checks have no backup in this model:** the blockchain record (5) is the only defence against an insider
   who has the real signing key and substitutes a fake paper (A7), and the 3-of-5 count (6) is the only defence
   if the chain wrongly reported Released with 2 approvals (A3). In the real system the 3-of-5 count is enforced
   inside the smart contract itself, which cannot report Released with fewer than 3 approvals.
4. **Why keep the overlapping checks?** (a) Checks 1-4 run BEFORE the private key is touched and before the
   network is used, so most bad requests fail cheaply and early. (b) Each gives a precise reason code
   (UNTRUSTED_SIGNER, SIGNATURE_INVALID, ...) for the audit log and the AI. (c) They still protect the paper if
   the blockchain or its gateway is wrong, down, or compromised.

---

## Comparison 5: AI detectors, fusion methods, thresholds, fairness

Data: **labelled synthetic** audit events (`ansh/threatdetect/synthetic.py`): training run seed 1
(6622 events, 413 attack), independent test run seed 2 (7275 events,
458 attack, 36 attack episodes of 6 types). An event is "flagged" when its score
is >= 40 (MEDIUM). FPR = share of normal events wrongly flagged. Episode = one complete attack; it counts as
detected if any of its events is flagged.

### A. Single detectors vs ways of combining them

| Detector / combination | Precision | Recall | F1 | False-positive rate | Episodes detected | Note |
| --- | ---: | ---: | ---: | ---: | :-: | --- |
| Rules only | 0.987 | 0.849 | 0.913 | 0.07 % | 36/36 | transparent, misses what no rule describes |
| Isolation Forest only | 0.796 | 0.478 | 0.598 | 0.82 % | 22/36 | no labels needed; weakest alone |
| Random Forest only | 0.786 | 0.941 | 0.857 | 1.72 % | 36/36 | learned patterns; more false alarms |
| Rules + RF (max) | 0.781 | 0.941 | 0.854 | 1.77 % | 36/36 |  |
| **All three, max() (ours)** | 0.755 | 0.941 | 0.838 | 2.05 % | 36/36 | any detector can raise the alarm |
| All three, average | 0.936 | 0.926 | 0.931 | 0.43 % | 36/36 | fewer false alarms, lower recall |
| All three, majority vote (2 of 3) | 0.916 | 0.908 | 0.912 | 0.56 % | 36/36 | fewer false alarms, lower recall |

### B. Episodes detected per attack type

| Attack type | Rules | Isolation Forest | Random Forest | Combined (ours) |
| --- | :-: | :-: | :-: | :-: |
| early_release_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| credential_stuffing | 6/6 | 4/6 | 6/6 | 6/6 |
| role_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| tampering | 6/6 | 0/6 | 6/6 | 6/6 |
| off_hours_bulk_access | 6/6 | 0/6 | 6/6 | 6/6 |
| blocked_paper_access | 6/6 | 6/6 | 6/6 | 6/6 |

### C. Choosing the alert threshold (combined score)

| Threshold | Precision | Recall | False-positive rate | False alarms |
| --- | ---: | ---: | ---: | ---: |
| 30 | 0.692 | 0.961 | 2.88 % | 196 |
| 40 (MEDIUM, ours) | 0.755 | 0.941 | 2.05 % | 140 |
| 50 | 0.824 | 0.941 | 1.35 % | 92 |
| 60 | 0.862 | 0.941 | 1.01 % | 69 |
| 70 (HIGH) | 0.905 | 0.917 | 0.65 % | 44 |
| 80 | 0.910 | 0.889 | 0.59 % | 40 |

### D. Fairness: does the model blame people for working at night?

| Model | False alarms on honest NIGHT events | False alarms on honest DAY events | Recall on attacks |
| --- | ---: | ---: | ---: |
| RF WITH hour/off-hours/weekend | 8.75 % | 0.36 % | 1.000 |
| **RF WITHOUT time features (ours)** | 0.14 % | 1.90 % | 0.941 |

### E. Alert grouping (alert fatigue)

| Measure | Value |
| --- | ---: |
| Events scoring MEDIUM or HIGH (one ping each) | 571 |
| Alerts after grouping per person within 10 minutes (ours) | 116 |
| Attack episodes in the test data | 36 |
| Reduction for the admin | 80 % fewer items to review |

### What this shows (honest reading)

1. **The detectors complement each other** (tables A and B). The Isolation Forest is weak alone (it finds 0 of 6
   tampering and 0 of 6 off-hours episodes) but adds unlabelled "unusual" signals; the Random Forest finds the
   most attack events; rules are the most precise.
2. **Combining with max() gives the highest recall (0.941)** of the three-detector options, but
   it is **not the best F1 on this data.** Averaging the three scores reaches F1 0.931 with far fewer
   false alarms (0.43 % vs 2.05 %) and still
   detects every episode here. The difference: 15 attack events are flagged by only ONE detector, and averaging
   drops 3 of them. We keep max() as a design rule ("any single strong detector, such as an integrity
   failure seen only by the rules, must be able to raise the alarm") and accept more reviews. With real logs,
   averaging or a tuned weighting should be re-tested (a good item for future work).
3. **Rules alone look almost perfect here** (precision 0.987, 36/36 episodes). That is a warning sign, not
   a victory: the synthetic attacks were written by the same team that wrote the rules. Real, new attacks are
   what the two ML models are for.
4. **Threshold 40 (MEDIUM)** keeps recall high; raising it trades recall for fewer false alarms (table C). HIGH
   (70) only RECOMMENDS a restriction; a human approves it.
5. **Fairness (table D):** with time-of-day inputs, the Random Forest wrongly flags
   8.75 % of honest night events; without them, 0.14 %. The price is a few more false alarms in the
   daytime (0.36 % -> 1.90 %). This reproduces, on the current data, the project's original
   finding (night false alarms 9.5 % -> 0.7 % on the older data set).
6. **Grouping** turns 571 flagged events into 116 incidents for the admin.
7. **Honest limit:** synthetic data, so all numbers are optimistic. They prove the pipeline works and compare the
   designs fairly on the same data; they are not a measure of real-world accuracy.

---

## Comparison 6: custodian thresholds and audit anchoring

### A. Who must agree before a paper opens?

Assumption for the comparison: each key holder independently has a **10 % chance of being corrupt**
(bribed, threatened, or careless with their key) and a **10 % chance of being absent** on exam
morning. "Exact" uses the binomial formula P(at least k of n) = sum C(n,i) p^i (1-p)^(n-i); "simulated" repeats the
situation 200,000 times with random numbers, as an independent check of the maths.

| Rule | Leak risk (exact) | Leak risk (simulated) | Exam can start (exact) | Exam can start (simulated) | Leak risk as odds |
| --- | ---: | ---: | ---: | ---: | ---: |
| One administrator / one key (typical system) | 10.000 % | 10.014 % | 90.00 % | 90.04 % | 1 in 10 |
| 2 of 3 | 2.800 % | 2.815 % | 97.20 % | 97.22 % | 1 in 36 |
| 2 of 5 | 8.146 % | 8.173 % | 99.95 % | 99.95 % | 1 in 12 |
| **3 of 5 (ours, release)** | 0.856 % | 0.868 % | 99.14 % | 99.16 % | 1 in 117 |
| 4 of 5 | 0.046 % | 0.050 % | 91.85 % | 91.82 % | 1 in 2,174 |
| 5 of 5 (everyone) | 0.001 % | 0.002 % | 59.05 % | 59.09 % | 1 in 100,000 |

**Reading it:** one key holder means a 10 % leak risk. 5-of-5 is the safest against leaks but the exam fails to start
whenever anyone is absent (59 % availability). **3 of 5** cuts the leak risk to under 1 % (about 12 times lower than
a single key holder) while the exam still starts more than 99 % of the time, which is why ExamVault uses it.
Freezing needs only 2 of 5 because stopping a suspected leak should be easy; undoing a freeze needs 3 of 5.
The simulated columns agree with the exact formula to within the expected random error.

### B. Audit log on the blockchain: every event vs one Merkle root per batch

| Events | Write every event on-chain | Merkle batching (ours) | Transactions and gas saved | Proof that one event is included | Time to build the tree |
| ---: | --- | --- | ---: | --- | ---: |
| 10 | 10 transactions | 1 transaction | 90.0 % | 4 hashes = 128 bytes | 6 ms (pure-Python Keccak) |
| 100 | 100 transactions | 1 transaction | 99.0 % | 7 hashes = 224 bytes | 65 ms (pure-Python Keccak) |
| 500 | 500 transactions | 1 transaction | 99.8 % | 9 hashes = 288 bytes | 353 ms (pure-Python Keccak) |
| 1000 | 1000 transactions | 1 transaction | 99.9 % | 10 hashes = 320 bytes | 698 ms (pure-Python Keccak) |

**Reading it:** `AuditAnchor.anchorBatch` stores a fixed-size record (root, previous root, first and last sequence
number, time) whatever the batch size, so the gas of one batch is about the gas of one single-event anchor. Batching
N events therefore saves about (1 - 1/N) of the transactions and gas, while any single event can still be proved
with only log2(N) hashes. Measured gas figures for 10 to 10,000 events can be produced on a Hardhat chain with
`npx hardhat run scripts/benchmark-anchoring.js` (in `harsh/examvault/blockchain`). For reference, sealing one
paper with `sealPaper` was measured at **280,418 gas**. (Tree-building time here uses the pure-Python Keccak from
`extra/`; the project's JavaScript library is much faster.)