# ExamVault Documents - main algorithms of ExamVault

Small runnable files for the core of our research: post-quantum cryptography, the 8 AI rules, the two ML models and how they are combined. Full explanation of each file: `ExamVault_Documents.docx`.

| File | Algorithm |
| --- | --- |
| 01_pqc_ml_kem_768.py | ML-KEM-768 quantum-safe key sharing |
| 02_pqc_ml_dsa_65.py | ML-DSA-65 quantum-safe signature (pinned signer) |
| 03_pqc_combined_seal_and_release.py | Combined: ML-KEM + HKDF + AES-GCM + SHA3 + ML-DSA, then release checks |
| 04_ai_eight_rules.py | The 8 AI rules and the rule score |
| 05_ml_isolation_forest.py | Isolation Forest (unsupervised, capped at MEDIUM) |
| 06_ml_random_forest.py | Random Forest (supervised, exact explanations, fairness fix) |
| 07_ai_combined_score_fusion.py | Combined score = max of the three, severity and alert grouping |
| toy_data.py | Small fake data used by files 05-06 |

Run one: `python examvault_documents/03_pqc_combined_seal_and_release.py` (needs `cryptography`, `numpy`, `scikit-learn`).
