# Comparison 6: custodian thresholds and audit anchoring

## A. Who must agree before a paper opens?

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

## B. Audit log on the blockchain: every event vs one Merkle root per batch

| Events | Write every event on-chain | Merkle batching (ours) | Transactions and gas saved | Proof that one event is included | Time to build the tree |
| ---: | --- | --- | ---: | --- | ---: |
| 10 | 10 transactions | 1 transaction | 90.0 % | 4 hashes = 128 bytes | 7 ms (pure-Python Keccak) |
| 100 | 100 transactions | 1 transaction | 99.0 % | 7 hashes = 224 bytes | 65 ms (pure-Python Keccak) |
| 500 | 500 transactions | 1 transaction | 99.8 % | 9 hashes = 288 bytes | 330 ms (pure-Python Keccak) |
| 1000 | 1000 transactions | 1 transaction | 99.9 % | 10 hashes = 320 bytes | 749 ms (pure-Python Keccak) |

**Reading it:** `AuditAnchor.anchorBatch` stores a fixed-size record (root, previous root, first and last sequence
number, time) whatever the batch size, so the gas of one batch is about the gas of one single-event anchor. Batching
N events therefore saves about (1 - 1/N) of the transactions and gas, while any single event can still be proved
with only log2(N) hashes. Measured gas figures for 10 to 10,000 events can be produced on a Hardhat chain with
`npx hardhat run scripts/benchmark-anchoring.js` (in `blockchain/examvault/blockchain`). For reference, sealing one
paper with `sealPaper` was measured at **280,418 gas**. (Tree-building time here uses the pure-Python Keccak from
`extra/`; the project's JavaScript library is much faster.)
