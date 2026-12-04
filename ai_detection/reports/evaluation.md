# threatdetect evaluation (LABELLED SYNTHETIC data)

Train: seed 1, 6622 events (413 attack). Test: independent seed 2, 7275 events (458 attack). alert if score >= 40 (MEDIUM).

## Event level

| Detector | Precision | Recall | F1 | False-positive rate | TP/FP/FN/TN |
|---|---|---|---|---|---|
| rules | 0.9873 | 0.8493 | 0.9131 | 0.0007 | 389/5/69/6812 |
| isolation_forest | 0.7964 | 0.4782 | 0.5975 | 0.0082 | 219/56/239/6761 |
| random_forest | 0.7865 | 0.941 | 0.8569 | 0.0172 | 431/117/27/6700 |
| combined | 0.7548 | 0.941 | 0.8377 | 0.0205 | 431/140/27/6677 |

## Episode level (detected / episodes)

| Scenario | Rules | Isolation Forest | Random Forest | Combined |
|---|---|---|---|---|
| early_release_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| credential_stuffing | 6/6 | 4/6 | 6/6 | 6/6 |
| role_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| tampering | 6/6 | 0/6 | 6/6 | 6/6 |
| off_hours_bulk_access | 6/6 | 0/6 | 6/6 | 6/6 |
| blocked_paper_access | 6/6 | 6/6 | 6/6 | 6/6 |

## Unseen attack type: `off_hours_bulk_access` removed from training

| Rules | Isolation Forest | Random Forest | Combined | Combined FPR |
|---|---|---|---|---|
| 6/6 | 0/6 | 0/6 | 6/6 | 0.0109 |

**Limits:** synthetic data written by the same team that wrote the rules, so these numbers are optimistic and are NOT a measure of real-world accuracy. They show the pipeline works and how the detectors complement each other.
