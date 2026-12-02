# Extra - every algorithm we used, one small file each

This folder has one short Python file for every algorithm in ExamVault.
Each file:

- runs on its own and shows the algorithm working (and stopping an attacker),
- has a "How it works" note at the bottom in simple words,
- says where the real code is in the project.

To run all of them:

```
python extra/run_all.py
```

Or run one, for example `python extra/crypto/01_ml_kem_768.py`.

You only need `cryptography`, `numpy` and `scikit-learn`, which `start.sh` already installs.

The examples always use the same people:
Aditya uploads the paper, Ayu opens it at exam time, C1 to C5 are the five custodians,
and Rohan is the attacker.

The files are tested by `extratest/test_extra_algorithms.py`.

What makes our project different, and where each part is in the code: [SIGNATURE_FEATURES.md](SIGNATURE_FEATURES.md).

## crypto/ (Aditya)

| File | What it is |
| --- | --- |
| 01_ml_kem_768.py | ML-KEM-768: sends the paper's key safely (quantum-safe) |
| 02_hkdf_sha256.py | HKDF: makes one AES key per paper version |
| 03_aes_256_gcm.py | AES-256-GCM: encrypts the PDF and detects any change |
| 04_sha3_256.py | SHA3-256: fingerprint of the encrypted file |
| 05_ml_dsa_65.py | ML-DSA-65: digital signature on the manifest (quantum-safe) |
| 06_scrypt_key_protection.py | scrypt: protects the key files with a passphrase |
| 07_hybrid_seal_and_release.py | The full flow: seal, then the 6 checks before release |
| 08_hash_chained_audit_log.py | Audit log that cannot be secretly edited |
| 09_insider_with_real_key.py | Insider-proof: even the real signing key is not enough to cheat |

## access_control/ (Nayan)

| File | What it is |
| --- | --- |
| 01_scrypt_password_hashing.py | Saving login passwords safely + password rules |
| 02_totp_two_factor.py | The 6-digit code from an authenticator app |
| 03_sessions_and_roles.py | Staying logged in, timeouts, and who can do what |
| 04_account_lockout.py | Locking the account after 5 wrong tries |

## blockchain/ (Harsh)

| File | What it is |
| --- | --- |
| 01_merkle_tree_audit_anchoring.py | Merkle tree: one hash on the blockchain protects many log lines |
| 02_shamir_secret_sharing.py | Splitting a key into 5 pieces, any 3 rebuild it (future version) |
| 03_time_lock_and_threshold_release.py | Contract rules: not before exam time, 3 of 5 custodians |
| 04_emergency_proposals_freeze.py | Emergency votes: freeze with 2 of 5, undo with 3 of 5 |

## ai/ (Ansh)

| File | What it is |
| --- | --- |
| 01_feature_extraction.py | Turning log events into 18 numbers |
| 02_rule_engine.py | The 8 rules and their points |
| 03_isolation_forest.py | Finding unusual behaviour without attack examples |
| 04_random_forest.py | Learning attack patterns, explaining why, and the night-worker fix |
| 05_score_fusion_and_alerts.py | Combining the 3 detectors and grouping alerts |
| 06_salted_risk_flags.py | Saving HIGH alerts on the blockchain without names |

`ai/toy_data.py` just makes small fake data for the AI demos.

## ai/rules/ (Ansh) - the 8 AI rules, one file each

| File | Rule | Points |
| --- | --- | ---: |
| rule_1_integrity_failure.py | INTEGRITY_FAILURE: tampering detected | 80 |
| rule_2_auth_failure_burst.py | AUTH_FAILURE_BURST: many failed logins | 75 |
| rule_3_early_release_probing.py | EARLY_RELEASE_PROBING: trying to open before exam time | 75 |
| rule_4_blocked_paper_access.py | BLOCKED_PAPER_ACCESS: pushing on a frozen paper | 70 |
| rule_5_role_probing.py | ROLE_PROBING: trying actions outside the role | 70 |
| rule_6_off_hours_bulk_access.py | OFF_HOURS_BULK_ACCESS: many papers at night | 65 |
| rule_7_high_request_rate.py | HIGH_REQUEST_RATE: too many requests too fast | 45 |
| rule_8_repeated_denials.py | REPEATED_DENIALS: refused again and again | 40 |

Each shows a normal case (quiet) and an attack case (fires). More in [ai/rules/README.md](ai/rules/README.md).

Full AI algorithm description (pseudocode, formulas, time sequence, settings, cost): [ai/ALGORITHM.md](ai/ALGORITHM.md).

## How it all fits together

1. Login: password (scrypt) + 6-digit code (TOTP) + session with a role.
2. Upload: ML-KEM -> HKDF -> AES-GCM -> SHA3 fingerprint -> ML-DSA signature -> saved in S3.
   The fingerprint and exam time go on the blockchain.
3. Before the exam: the contract refuses any approval. Custodians can freeze the paper if needed.
4. Exam time: 3 of 5 custodians approve on the blockchain.
5. Release: the 6 checks pass, then the paper is decrypted.
6. Every action goes into the signed audit log, and batches are saved on the blockchain.
7. The AI watches the log, gives each event a score, and alerts the admin.
