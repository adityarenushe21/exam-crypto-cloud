# Comparison 5: AI detectors, fusion methods, thresholds, fairness

Data: **labelled synthetic** audit events (`ansh/threatdetect/synthetic.py`): training run seed 1
(6622 events, 413 attack), independent test run seed 2 (7275 events,
458 attack, 36 attack episodes of 6 types). An event is "flagged" when its score
is >= 40 (MEDIUM). FPR = share of normal events wrongly flagged. Episode = one complete attack; it counts as
detected if any of its events is flagged.

## A. Single detectors vs ways of combining them

| Detector / combination | Precision | Recall | F1 | False-positive rate | Episodes detected | Note |
| --- | ---: | ---: | ---: | ---: | :-: | --- |
| Rules only | 0.987 | 0.849 | 0.913 | 0.07 % | 36/36 | transparent, misses what no rule describes |
| Isolation Forest only | 0.796 | 0.478 | 0.598 | 0.82 % | 22/36 | no labels needed; weakest alone |
| Random Forest only | 0.786 | 0.941 | 0.857 | 1.72 % | 36/36 | learned patterns; more false alarms |
| Rules + RF (max) | 0.781 | 0.941 | 0.854 | 1.77 % | 36/36 |  |
| **All three, max() (ours)** | 0.755 | 0.941 | 0.838 | 2.05 % | 36/36 | any detector can raise the alarm |
| All three, average | 0.936 | 0.926 | 0.931 | 0.43 % | 36/36 | fewer false alarms, lower recall |
| All three, majority vote (2 of 3) | 0.916 | 0.908 | 0.912 | 0.56 % | 36/36 | fewer false alarms, lower recall |

## B. Episodes detected per attack type

| Attack type | Rules | Isolation Forest | Random Forest | Combined (ours) |
| --- | :-: | :-: | :-: | :-: |
| early_release_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| credential_stuffing | 6/6 | 4/6 | 6/6 | 6/6 |
| role_probing | 6/6 | 6/6 | 6/6 | 6/6 |
| tampering | 6/6 | 0/6 | 6/6 | 6/6 |
| off_hours_bulk_access | 6/6 | 0/6 | 6/6 | 6/6 |
| blocked_paper_access | 6/6 | 6/6 | 6/6 | 6/6 |

## C. Choosing the alert threshold (combined score)

| Threshold | Precision | Recall | False-positive rate | False alarms |
| --- | ---: | ---: | ---: | ---: |
| 30 | 0.692 | 0.961 | 2.88 % | 196 |
| 40 (MEDIUM, ours) | 0.755 | 0.941 | 2.05 % | 140 |
| 50 | 0.824 | 0.941 | 1.35 % | 92 |
| 60 | 0.862 | 0.941 | 1.01 % | 69 |
| 70 (HIGH) | 0.905 | 0.917 | 0.65 % | 44 |
| 80 | 0.910 | 0.889 | 0.59 % | 40 |

## D. Fairness: does the model blame people for working at night?

| Model | False alarms on honest NIGHT events | False alarms on honest DAY events | Recall on attacks |
| --- | ---: | ---: | ---: |
| RF WITH hour/off-hours/weekend | 8.75 % | 0.36 % | 1.000 |
| **RF WITHOUT time features (ours)** | 0.14 % | 1.90 % | 0.941 |

## E. Alert grouping (alert fatigue)

| Measure | Value |
| --- | ---: |
| Events scoring MEDIUM or HIGH (one ping each) | 571 |
| Alerts after grouping per person within 10 minutes (ours) | 116 |
| Attack episodes in the test data | 36 |
| Reduction for the admin | 80 % fewer items to review |

## What this shows (honest reading)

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
