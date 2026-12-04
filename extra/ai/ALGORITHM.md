# AI threat detection: full algorithm description

This page describes the AI module of ExamVault (Ansh Sahni's part) the way a research paper would:
what goes in, what comes out, each step as pseudocode, the formulas, the time order of events,
the cost, the settings, and the limits.

Real code: `ai_detection/threatdetect/`. Simple runnable versions: `extra/ai/01` to `06` and `extra/ai/rules/`.

---

## 1. The problem in one line

Given the stream of signed audit-log events, decide for each event, as it arrives, whether the
person behind it is attacking the exam system, and explain why.

## 2. Notation

| Symbol | Meaning |
| --- | --- |
| e_t | the audit event that arrives at time t |
| a(e) | the person ("actor") of event e, written as role:user |
| H_a | the recent history of actor a (last 1 hour of their events) |
| x_t | the 18-number feature vector made from e_t and H_a |
| R(x) | rule score, 0 to 100 |
| p(x) | Random Forest probability that x is an attack, 0 to 1 |
| s(x) | Isolation Forest anomaly score, 0 to 1 |
| r_t | final risk score of event e_t, 0 to 100 |
| W10, W60 | sliding windows of 10 minutes and 60 minutes |

## 3. Pipeline (one picture)

```
 signed audit log  ->  watcher (every 2 s)  ->  feature extraction (18 numbers)
                                                   |
                       +---------------------------+---------------------------+
                       |                           |                           |
                 8 rules  R(x)            Random Forest  p(x)        Isolation Forest  s(x)
                 (0-100)                  (15 features, 0-1)         (18 features, 0-1)
                       |                           |                           |
                       +--------------> r = max(R, 100p, 65s) <----------------+
                                                   |
                               severity: HIGH >= 70, MEDIUM >= 40, else LOW
                                                   |
                               alert grouping per actor (10-minute window)
                                                   |
                         alert store + dashboard  ->  HIGH only: salted flag on blockchain
                                                   |
                                         admin reviews and decides
```

## 4. The algorithms

### Algorithm 1: streaming feature extraction

```
Input : event e_t, histories H (one per actor)
Output: feature vector x_t (18 numbers)

1. a <- role:user of e_t
2. append e_t to H_a
3. remove from H_a every event older than t - 60 min
4. S <- events in H_a with time > t - 10 min           (short window W10)
5. L <- H_a                                            (long window W60)
6. time features   : hour (IST), night = hour < 8 or hour >= 20, weekend
7. volume features : |S|, release requests in L, distinct papers in L
8. failure features: denied in S, failed in S, login failures in S,
                     too-early tries in L, tampering errors in L,
                     role errors in L, blocked-paper tries in L,
                     seconds since a's previous event (capped at 3600)
9. event flags     : is release, is upload, is denied, is failed
10. return x_t
```

- Uses only the past (no look-ahead), so training and live use behave the same.
- Cost: O(|H_a|) per event; memory O(events in the last hour).

### Algorithm 2: rule scoring

```
Input : feature vector x
Output: rule score R(x), list of reason codes

1. hits <- []
2. for each rule (name, points, condition) in the 8 rules:
3.     if condition(x) is true: add (name, points) to hits
4. if hits is empty: return 0, []
5. sort hits by points, highest first
6. R <- min(100, points of hits[0] + 5 * (number of hits - 1))
7. return R, names in hits
```

- Formula: R(x) = min(100, max_k P_k + 5 (n - 1)), n = number of rules that fired.
- Cost: O(1) per event (8 fixed checks).
- Details of each rule: `extra/ai/rules/`.

### Algorithm 3: Isolation Forest (training once, scoring per event)

```
Training
Input : normal feature vectors X_normal (18 numbers each)
1. build 300 isolation trees; each tree uses a random sample of up to 256 rows
   and splits on a random feature at a random value until points are alone
2. raw(x) <- average path length over the trees, turned into an anomaly value
3. low  <- 97th percentile of raw over X_normal
   high <- 99.9th percentile of raw over X_normal

Scoring
Input : x
4. s(x) <- clip( (raw(x) - low) / (high - low), 0, 1 )
5. return s(x)
```

- Formula (Liu et al., 2008): anomaly = 2^( -E[h(x)] / c(n) ), where E[h(x)] is the average path length
  and c(n) is the average path length for n points. Short paths = unusual.
- In the risk score it is used as 65 * s(x), so on its own it can never go above MEDIUM.
- Cost: training O(300 * 256 * log 256); scoring O(300 * log 256) per event.

### Algorithm 4: Random Forest with explanation

```
Training
Input : labelled vectors (X, y), y = 1 for attack, 0 for normal
1. drop the 3 time features (hour, night, weekend)  -> 15 features
2. train 200 decision trees, max depth 8, min 2 samples per leaf,
   class weights balanced (attacks are rare)

Scoring
Input : x
3. p(x) <- average over trees of the attack share in the leaf that x reaches

Explanation
4. for each tree: follow x from root to leaf; at each split, add the change in
   attack share to the feature used at that split
5. average over trees -> contribution of each feature
6. report the top 3 features with positive contribution
```

- Exact identity: p(x) = bias + sum of feature contributions (checked in our tests).
- Time features removed on purpose: it stopped the model from flagging staff who work late
  (night false alarms 9.5% -> 0.7%).
- Cost: scoring O(200 * 8) per event.

### Algorithm 5: score fusion, severity and alert grouping

```
Input : event e_t, R, p, s, open alerts per actor
Output: nothing, a new alert, or an update to an open alert

1. r <- round( max(R, 100 * p, 65 * s) )
2. if s >= 0.75: add reason UNUSUAL_BEHAVIOUR
3. if no reason and r >= 40: add LEARNED_ATTACK_PATTERN (if 100p >= 65s) else UNUSUAL_BEHAVIOUR
4. severity <- HIGH if r >= 70, MEDIUM if r >= 40, else LOW
5. if LOW: stop
6. A <- open alert of this actor, if its last event was within 10 minutes
7. if A exists and the new event names a DIFFERENT major attack: A <- none
8. if A exists:
       A.suppressed_count += 1
       if r > A.score or the event has a new reason:
           upgrade A (score, severity, reasons, top features) and record it in A.history
   else:
       create a new alert (score, severity, reasons, top 3 features, components)
9. if the alert is (or became) HIGH: send a salted flag to the blockchain (Algorithm 6)
```

- Why max(): any one detector can raise the alarm; an average could hide a clear signal.
- Grouping keeps one alert per incident, so admins are not flooded.
- An upgrade is never hidden: escalation is written into the alert's history.

### Algorithm 6: private on-chain risk flag

```
Input : HIGH alert A, secret salt K (32 bytes, kept on the server)
1. subject <- HMAC-SHA3-256(K, A.role + ":" + A.user)
2. reason  <- SHA3-256(canonical JSON of A's score, reasons, top features, model version)
3. call AuditAnchor.flagRisk(subject, A.score, reason, A.event_hash) through the gateway
4. if the gateway is down: keep the alert, mark the flag as failed
```

- No names on the blockchain; the university can still check a name with K.

### Extra safety step inside the watcher

```
every 2 seconds:
1. read the audit log
2. verify the hash chain of the whole log
3. if the chain is broken: raise one HIGH alert AUDIT_LOG_TAMPERED (score 100) and stop scoring
4. otherwise score only the new events (Algorithms 1, 2, 5) and save the last sequence number
```

- On restart, old events are replayed silently to rebuild the windows, so counts stay correct.
- Dashboard auto-refreshes and demo-only helper buttons are not scored.

## 5. Time sequence: what happens to one event

Example: Rohan clicks Release on CS301 at 09:36:00 (his 4th early try).

| Time | Where | What happens |
| --- | --- | --- |
| 09:36:00.000 | Release service (Aditya) | Check 4 fails, request refused with RELEASE_TIME_NOT_REACHED |
| 09:36:00.010 | Audit log | Event #57 written, hash-chained to #56, signed with ML-DSA |
| up to +2 s | Watcher (Ansh) | Next poll reads event #57 and verifies the whole chain |
| +2 s | Algorithm 1 | Rohan's windows updated: early_release_1h = 4, denied_10m = 4 |
| +2 s | Algorithm 2 | EARLY_RELEASE_PROBING (75) + REPEATED_DENIALS (40) -> R = 80 |
| +2 s | Algorithms 3, 4 | p = Random Forest probability, s = anomaly score |
| +2 s | Algorithm 5 | r = max(80, 100p, 65s) >= 80 -> HIGH; Rohan's open MEDIUM alert is escalated |
| +2 s | Dashboard (Nayan) | Admin sees HIGH alert with reasons and top 3 features |
| +2 s | Algorithm 6 | Salted flag sent to AuditAnchor.flagRisk (Harsh) |
| later | Admin | Reviews and may restrict Rohan's account |

Training happens once, before use:

| Step | What |
| --- | --- |
| 1 | Generate labelled synthetic logs (training seed 1) |
| 2 | Run Algorithm 1 over them in time order -> feature vectors |
| 3 | Train Isolation Forest on normal rows only; Random Forest on all rows |
| 4 | Save the model with its feature list and version |
| 5 | Evaluate on a separate synthetic run (seed 2) |

## 6. Settings

| Setting | Value | Why |
| --- | --- | --- |
| Short / long window | 10 min / 60 min | bursts vs slow probing |
| Night hours | before 08:00, from 20:00 IST | used only by the off-hours rule |
| Isolation Forest | 300 trees, anomaly 0 at 97th and 1 at 99.9th percentile | about 3% of normal behaviour can score above 0 |
| Isolation Forest weight | 65 | can raise MEDIUM, never HIGH alone |
| UNUSUAL_BEHAVIOUR reason | s >= 0.75 | only clearly unusual events |
| Random Forest | 200 trees, depth 8, leaf >= 2, balanced classes, 15 features | stable, explainable, no time bias |
| Severity | HIGH >= 70, MEDIUM >= 40 | HIGH only suggests a restriction |
| Grouping window | 10 min per actor | one alert per incident |
| Watcher interval | 2 s | near real time |

## 7. Cost per event

| Step | Cost |
| --- | --- |
| Features | O(events of that person in the last hour) |
| Rules | O(1), 8 checks |
| Isolation Forest | O(300 x log 256) |
| Random Forest | O(200 x 8) |
| Fusion and grouping | O(1) |

## 8. Results (synthetic data, see extratest/results/c5_ai_detectors_and_fusion.md)

- All 36 attack episodes detected; false-positive rate 2.05% per event; recall 0.941; precision 0.755.
- An attack type left out of training was still detected 6 of 6 times.
- Night false alarms 9.5% -> 0.7% after removing time features from the Random Forest.

## 9. Limits

- All data is synthetic; real logs are needed to tune thresholds and retrain.
- Rule thresholds are starting values, not universal constants.
- Averaging the three scores gave fewer false alarms on our data but missed a few attacks; we kept max().
- The AI only recommends; every restriction is a human decision.

## 10. References

- F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation Forest," IEEE ICDM, 2008.
- L. Breiman, "Random Forests," Machine Learning, 2001.
- A. P. Singh, A. Sharma, "A systematic literature review on insider threats," arXiv:2212.05347, 2022.
- S. Neupane et al., "Explainable Intrusion Detection Systems (X-IDS)," arXiv:2207.06236, 2022.
- V. Z. Mohale, I. C. Obagbuwa, "XAI in intrusion detection systems," Frontiers in AI, 2025.
- Z. Wu et al., "Fair Anomaly Detection For Imbalanced Groups," arXiv:2409.10951, 2024.
- Full list with notes: `research_papers/`.
