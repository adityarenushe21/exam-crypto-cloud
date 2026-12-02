# Extra: every algorithm, one file each

This folder explains **every algorithm used in ExamVault**, one at a time.

- Each file is a **small, runnable program**: run it and see the algorithm working, including how it stops an attacker.
- Each file ends with a long **"HOW IT WORKS (detailed explanation)"** section: what the algorithm is, the steps inside it, why we chose it, how ExamVault uses it, and an example story.
- Each file names the **real project code** that it explains, so you can go from the simple version to the full one.

Every claim in these files is checked by 72 tests in [`extratest/test_extra_algorithms.py`](../extratest/test_extra_algorithms.py), and [`extratest/`](../extratest/README.md) compares each choice with its alternatives.

The files are for learning and for the viva. The running system uses the real modules in `aditya/`, `nayan/`, `ansh/` and `harsh/`.

## Run them

```bash
# from the repository root, with the project's Python environment active
python extra/run_all.py                       # all 22 files, one after another
python extra/crypto/01_ml_kem_768.py          # or any single file
```

The only libraries needed are `cryptography` (≥ 48, for ML-KEM and ML-DSA), `numpy` and `scikit-learn`, which `./start.sh` already installs. The access-control and blockchain files need only standard Python.

## The examples use the same people every time

| Name | Role |
| --- | --- |
| **Aditya** | Exam authority: seals (uploads) the paper |
| **Ayu** | Release officer: opens the paper at exam time |
| **C1 to C5** | The five custodians (3 of 5 must approve a release) |
| **Rohan** | The attacker |

## Index

### 1. Cryptography: lock, seal, check (`crypto/`)

| File | Algorithm | What it protects |
| --- | --- | --- |
| `01_ml_kem_768.py` | **ML-KEM-768** (FIPS 203), post-quantum key encapsulation | Delivers the secret key safely, even against future quantum computers |
| `02_hkdf_sha256.py` | **HKDF-SHA-256** (RFC 5869), key derivation, also written by hand | Turns the secret into one AES key for one paper version |
| `03_aes_256_gcm.py` | **AES-256-GCM**, authenticated encryption, nonce and AAD | Hides the PDF and detects any change |
| `04_sha3_256.py` | **SHA3-256** (FIPS 202) fingerprint | Detects a swapped or corrupted file |
| `05_ml_dsa_65.py` | **ML-DSA-65** (FIPS 204) post-quantum signature, pinned signer | Proves who made the manifest and that it was not edited |
| `06_scrypt_key_protection.py` | **scrypt** passphrase stretching for key files | A stolen key file is useless without the passphrase |
| `07_hybrid_seal_and_release.py` | **The full pipeline**: seal, then the **six release checks** | Every attack is refused at the right check; the paper opens only when all six pass |
| `08_hash_chained_audit_log.py` | **Signed hash chain** for the audit log | Nobody can edit, delete or reorder log entries unnoticed |

### 2. Access control: who gets in (`access_control/`)

| File | Algorithm | What it protects |
| --- | --- | --- |
| `01_scrypt_password_hashing.py` | **scrypt** password hashing + password policy | Stolen user file does not reveal passwords |
| `02_totp_two_factor.py` | **TOTP** (RFC 6238 / 4226) with replay protection, checked against the official test vector | A stolen password alone is not enough |
| `03_sessions_and_roles.py` | **Session tokens** (hashed, 30 min idle / 8 h max) + **role-based access** | Stolen or forgotten sessions expire; each role can do only its own job |
| `04_account_lockout.py` | **Sliding-window lockout** (5 failures / 15 min) + admin restrictions | Online password guessing |

### 3. Blockchain: rules nobody can change (`blockchain/`)

| File | Algorithm | What it protects |
| --- | --- | --- |
| `01_merkle_tree_audit_anchoring.py` | **Keccak-256** (written out) + **Merkle tree** + inclusion proofs | One on-chain root protects a whole batch of audit events |
| `02_shamir_secret_sharing.py` | **Shamir secret sharing** 3-of-5 over GF(2⁸) | Future scope: custodians hold real pieces of the key |
| `03_time_lock_and_threshold_release.py` | **Smart-contract time lock + 3-of-5 release** (Python model of `ExamVault.sol`) | No release before exam time; no single person can release |
| `04_emergency_proposals_freeze.py` | **Custodian-voted proposals**: freeze 2-of-5, others 3-of-5, expiry, rounds | Fast stop on a leak; hard to undo |

### 4. AI threat detection: watch, score, explain, alert (`ai/`)

| File | Algorithm | What it does |
| --- | --- | --- |
| `01_feature_extraction.py` | **Streaming sliding-window features** (18 per event) | Turns audit events into numbers |
| `02_rule_engine.py` | **8 transparent rules** with points and reason codes | Catches known attack patterns, explainably |
| `03_isolation_forest.py` | **Isolation Forest** (unsupervised, capped at MEDIUM) | Flags unusual behaviour without attack labels |
| `04_random_forest.py` | **Random Forest** + decision-path explanation + **fairness fix** | Learns attack patterns, says why, without blaming night workers |
| `05_score_fusion_and_alerts.py` | **max() fusion**, severity, **alert grouping and escalation** | One clear incident per attack, never hiding a worse one |
| `06_salted_risk_flags.py` | **Salted HMAC-SHA3-256** risk flags on the blockchain | Permanent record of HIGH alerts without exposing names |

`ai/toy_data.py` makes small **synthetic** feature vectors for the AI demos. The project's own evaluation also uses synthetic data (`ansh/threatdetect/synthetic.py`), because real attack logs from a university are not available; its results are in `ansh/reports/evaluation.md`.

## How the algorithms fit together

1. **Login:** scrypt password, then TOTP code, then a session token whose role decides what you may do.
2. **Seal:** ML-KEM-768 → HKDF → AES-256-GCM → SHA3-256 fingerprint → ML-DSA-65 signed manifest → stored in Amazon S3. The fingerprint and release time are recorded on the ExamVault smart contract.
3. **Wait:** the contract refuses approvals before the release time. Custodians can freeze the paper (2 of 5) if a leak is suspected.
4. **Approve:** at exam time 3 of 5 custodians approve on the chain.
5. **Release:** six checks (signer, signature, fingerprint, time, chain, custodians), then decrypt.
6. **Record:** every action becomes a signed, hash-chained audit event. Batches are anchored on the chain as Merkle roots.
7. **Watch:** the AI turns events into features, scores them with rules, Random Forest and Isolation Forest, groups alerts, and records HIGH alerts on the chain as salted hashes. An admin reviews and decides.
