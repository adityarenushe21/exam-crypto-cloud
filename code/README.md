# code/ - the main algorithms of ExamVault

Each file holds the real implementation from the project, with a detailed description at the top. The original file is named in each header.

| File | Algorithm | Novelty link | Original |
| --- | --- | --- | --- |
| 01_ml_kem_768_key_encapsulation.py | ML-KEM-768 key encapsulation (NIST FIPS 203) | N5 - quantum-safe exam papers | `aditya/examcrypto/kem.py` |
| 02_hkdf_sha256_key_derivation.py | HKDF-SHA-256 per-paper key derivation (RFC 5869) | N5 | `aditya/examcrypto/kdf.py` |
| 03_aes_256_gcm_authenticated_encryption.py | AES-256-GCM authenticated encryption (NIST SP 800-38D) | N1, N5 | `aditya/examcrypto/aead.py` |
| 04_sha3_256_fingerprint.py | SHA3-256 fingerprint and canonical hashing (FIPS 202) | N1, N2 | `aditya/examcrypto/hashing.py` |
| 05_ml_dsa_65_signatures_pinned_signer.py | ML-DSA-65 signatures with a pinned signer (FIPS 204) | N1, N5 | `aditya/examcrypto/signatures.py` |
| 06_seal_and_release_pipeline.py | Seal pipeline and fail-closed release checks | N1 - release as one rule with two clocks and a threshold | `aditya/examcrypto/pipeline.py` |
| 07_release_service_chain_checks.py | Release service: ordered checks with the blockchain | N1 | `aditya/examcrypto/service.py` |
| 08_signed_hash_chained_audit_log.py | Hash-chained, ML-DSA-signed audit log | N2 - verify first, then score | `aditya/examcrypto/events.py` |
| 09_scrypt_key_protection.py | scrypt-stretched key-file protection | Security finding from benchmarking | `aditya/examcrypto/keystore.py` |
| 10_examvault_threshold_release_contract.sol | ExamVault smart contract: time lock + 3-of-5 release + 2-of-5 freeze | N1 - second clock and threshold | `harsh/examvault/blockchain/contracts/ExamVault.sol` |
| 11_audit_anchor_merkle_contract.sol | AuditAnchor contract: Merkle roots and salted risk flags | N2 | `harsh/examvault/blockchain/contracts/AuditAnchor.sol` |
| 12_behaviour_feature_extraction.py | 18 behaviour features per event (sliding windows, no look-ahead) | N3, N4 | `ansh/threatdetect/features.py` |
| 13_eight_expert_rules.py | Eight expert rules and the rule score | N3 | `ansh/threatdetect/rules.py` |
| 14_isolation_forest_random_forest_models.py | Isolation Forest + Random Forest with exact tree-path explanations | N3, N4 | `ansh/threatdetect/model.py` |
| 15_capped_hybrid_score_fusion.py | Capped hybrid score fusion and severity | N3 - capped hybrid score with exact reasons | `ansh/threatdetect/scoring.py` |
| 16_verify_then_score_watcher.py | Watcher: verify the signed log, then score and alert | N2 - verify first, then score | `ansh/threatdetect/watcher.py` |
| 17_salted_onchain_risk_flags.py | Pseudonymous on-chain risk flags (HMAC-SHA3) | Privacy by design | `ansh/threatdetect/chainflag.py` |
| 18_totp_two_factor_login.py | TOTP two-factor codes with replay protection (RFC 6238) | Access control | `nayan/controlcenter/totp.py` |

Novelty: N1 release as one rule (two clocks + 3 of 5), N2 verify-then-score log, N3 capped hybrid score with exact reasons, N4 fairness fix (no time-of-day in the Random Forest), N5 quantum-safe papers at measured cost.
