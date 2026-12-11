# Research papers - reference material for ExamVault

This folder has 30 research papers and standards that are directly related to our project.
Every paper here was checked to be real (title, authors, year and link).

- 24 of 30 (80%) are from 2022 or later.
- 6 of 30 (20%) are older papers, kept because they are the original
  papers of algorithms we use (Kyber, Dilithium, scrypt, Shamir, Random Forest, Isolation Forest).

For each paper there is a short note with: what the paper says, how it relates to ExamVault,
where to cite it in our report, and the IEEE reference.
All IEEE references together are in [REFERENCES_IEEE.md](REFERENCES_IEEE.md).

## Getting the PDFs

The PDFs are not stored in this GitHub repo, because most papers are copyrighted and the repo is public.
To download the free ones onto your own computer, run:

```
python research_papers/download_papers.py
```

This saves them in `research_papers/pdf/` (that folder is ignored by git, so it never gets uploaded).
25 papers have a free PDF. For the other 5, the script prints the link;
open it while logged in to the MIT-WPU library (IEEE Xplore / ACM / Springer).

## Folders

| Folder | Topic | Papers |
| --- | --- | ---: |
| `01_post_quantum_crypto_and_cloud/` | Post-quantum crypto and cloud storage | 12 |
| `02_exam_paper_security_and_blockchain/` | Exam paper security and blockchain | 5 |
| `03_ai_threat_detection/` | AI threat detection | 6 |
| `04_access_control/` | Access control | 1 |
| `05_classic_foundations_before_2022/` | Classic foundations (before 2022) | 6 |

## All papers

| ID | Year | Title | Type | Used for |
| --- | --- | --- | --- | --- |
| P01 | 2024 | [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](01_post_quantum_crypto_and_cloud/P01_nist_fips_203_ml_kem.md) | Standard (NIST) | Aditya (crypto) |
| P02 | 2024 | [FIPS 204: Module-Lattice-Based Digital Signature Standard](01_post_quantum_crypto_and_cloud/P02_nist_fips_204_ml_dsa.md) | Standard (NIST) | Aditya (crypto) |
| P03 | 2022 | [Status Report on the Third Round of the NIST Post-Quantum Cryptography Standardization Process (NIST IR 8413)](01_post_quantum_crypto_and_cloud/P03_nist_ir_8413_third_round_report.md) | Technical report (NIST) | Aditya (crypto) |
| P04 | 2025 | [Recommendations for Key-Encapsulation Mechanisms (NIST SP 800-227)](01_post_quantum_crypto_and_cloud/P04_nist_sp_800_227_kem_recommendations.md) | Guideline (NIST) | Aditya (crypto) |
| P05 | 2024 | [Transition to Post-Quantum Cryptography Standards (NIST IR 8547)](01_post_quantum_crypto_and_cloud/P05_nist_ir_8547_transition_to_pqc.md) | Technical report (NIST) | Aditya (crypto) |
| P06 | 2025 | [Post-Quantum Cryptography and Quantum-Safe Security: A Comprehensive Survey](01_post_quantum_crypto_and_cloud/P06_chhetri_2025_pqc_survey.md) | Survey (arXiv / ACM) | Aditya (crypto) |
| P07 | 2024 | [Migrating Software Systems Towards Post-Quantum Cryptography - A Systematic Literature Review](01_post_quantum_crypto_and_cloud/P07_nather_2024_pqc_migration_slr.md) | Systematic literature review (arXiv) | Aditya (crypto) |
| P08 | 2024 | [X-Wing: The Hybrid KEM You've Been Looking For](01_post_quantum_crypto_and_cloud/P08_barbosa_2024_x_wing_hybrid_kem.md) | Research paper (IACR) | Aditya (crypto) |
| P09 | 2026 | [Study of Post Quantum status of Widely Used Protocols](01_post_quantum_crypto_and_cloud/P09_mallick_2026_pq_status_of_protocols.md) | Survey (arXiv, Cisco Research) | Aditya (crypto) |
| P10 | 2026 | [Harvest now, decrypt later](01_post_quantum_crypto_and_cloud/P10_europol_2026_harvest_now_decrypt_later.md) | Report (Europol) | Aditya (crypto) |
| P11 | 2026 | [Benchmarking Post-Quantum Key Encapsulation in S3-Compatible Object Storage under Client Concurrency](01_post_quantum_crypto_and_cloud/P11_lingala_2026_pq_kem_s3_object_storage.md) | Research paper (arXiv) | Aditya (crypto + S3) |
| P12 | 2026 | [A Hybrid Post-Quantum Encryption Architecture with Self-Hosted Key Management for SME Cloud Data Protection](01_post_quantum_crypto_and_cloud/P12_junaid_2026_hybrid_pq_cloud_key_management.md) | Research paper (arXiv) | Aditya (crypto + S3) |
| P13 | 2025 | [Assure-exam: A blockchain-based assurance framework for secure and transparent Exam Paper Distribution](02_exam_paper_security_and_blockchain/P13_farhan_2025_assure_exam.md) | Workshop paper (IEEE ACSAC Workshops) | Harsh (blockchain) |
| P14 | 2025 | [Blockchain-Powered Question Paper Leakage Prevention System](02_exam_paper_security_and_blockchain/P14_yadav_2025_question_paper_leakage_prevention.md) | Conference paper (SciTePress) | Harsh (blockchain) |
| P15 | 2026 | [ParikkhaChain: Blockchain-Based Result Processing and Privacy-Preserving Academic Record Management for the Complete Examination Lifecycle](02_exam_paper_security_and_blockchain/P15_momin_2026_parikkhachain.md) | Research paper (arXiv) | Harsh (blockchain) |
| P16 | 2024 | [Send Message to the Future? Blockchain-based Time Machines for Decentralized Reveal of Locked Information](02_exam_paper_security_and_blockchain/P16_li_2024_blockchain_time_machines.md) | Research paper (arXiv) | Harsh (blockchain) |
| P17 | 2026 | [Lightweight Tamper-Evident Log Integrity Verification for IoT Edge Environments: A Merkle-Tree Pipeline with Adaptive Chunking](02_exam_paper_security_and_blockchain/P17_yagiz_2026_merkle_tamper_evident_logs.md) | Research paper (arXiv) | Harsh (blockchain) + Aditya (audit log) |
| P18 | 2022 | [A systematic literature review on insider threats](03_ai_threat_detection/P18_singh_2022_insider_threats_slr.md) | Systematic literature review (arXiv) | AI threat detection |
| P19 | 2022 | [Explainable Intrusion Detection Systems (X-IDS): A Survey of Current Methods, Challenges, and Opportunities](03_ai_threat_detection/P19_neupane_2022_explainable_ids_survey.md) | Survey (arXiv) | AI threat detection |
| P20 | 2023 | [Explainable Artificial Intelligence and Cybersecurity: A Systematic Literature Review](03_ai_threat_detection/P20_mendes_2023_xai_cybersecurity_slr.md) | Systematic literature review (arXiv) | AI threat detection |
| P21 | 2025 | [A systematic review on the integration of explainable artificial intelligence in intrusion detection systems to enhancing transparency and interpretability in cybersecurity](03_ai_threat_detection/P21_mohale_2025_xai_in_ids_review.md) | Journal review (Frontiers in AI) | AI threat detection |
| P22 | 2024 | [Fair Anomaly Detection For Imbalanced Groups](03_ai_threat_detection/P22_wu_2024_fair_anomaly_detection.md) | Research paper (arXiv) | AI threat detection |
| P23 | 2024 | [siForest: Detecting Network Anomalies with Set-Structured Isolation Forest](03_ai_threat_detection/P23_djidjev_2024_siforest.md) | Research paper (arXiv) | AI threat detection |
| P24 | 2023 | [Security and Privacy Failures in Popular 2FA Apps](04_access_control/P24_gilsenan_2023_2fa_apps_failures.md) | Conference paper (USENIX Security) | Access control |
| P25 | 2018 | [CRYSTALS - Kyber: a CCA-secure module-lattice-based KEM](05_classic_foundations_before_2022/P25_bos_2018_crystals_kyber.md) | Conference paper (IEEE EuroS&P) | Aditya (crypto) |
| P26 | 2018 | [CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme](05_classic_foundations_before_2022/P26_ducas_2018_crystals_dilithium.md) | Journal paper (IACR TCHES) | Aditya (crypto) |
| P27 | 2009 | [Stronger Key Derivation via Sequential Memory-Hard Functions](05_classic_foundations_before_2022/P27_percival_2009_scrypt.md) | Conference paper (BSDCan) | key files + login passwords |
| P28 | 1979 | [How to Share a Secret](05_classic_foundations_before_2022/P28_shamir_1979_how_to_share_a_secret.md) | Journal paper (Communications of the ACM) | Harsh (ChronoSeal) |
| P29 | 2001 | [Random Forests](05_classic_foundations_before_2022/P29_breiman_2001_random_forests.md) | Journal paper (Machine Learning) | AI threat detection |
| P30 | 2008 | [Isolation Forest](05_classic_foundations_before_2022/P30_liu_2008_isolation_forest.md) | Conference paper (IEEE ICDM) | AI threat detection |

## Notes

- Some 2024-2026 papers are arXiv preprints (shared publicly but not yet peer-reviewed). They are useful
  because they are very recent and very close to our work, but for strong claims prefer the NIST standards,
  the USENIX, IEEE, ACM and Frontiers papers.
- The most important related work to compare against is P13 (Assure-exam, 2025) and P14 (question paper
  leakage prevention, 2025): both use blockchain for exam papers, but from their abstracts neither
  uses post-quantum encryption or AI-based monitoring.
