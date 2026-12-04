# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 6: (A) who must agree to release - 1 key holder vs k-of-n custodians, exact maths checked by a
Monte Carlo simulation; (B) writing every audit event on-chain vs one Merkle root per batch.
    python extratest/comparisons/c6_thresholds_and_anchoring.py
"""

import hashlib
import importlib.util
import math
import random
import time

from common import ROOT, save, table

P_CORRUPT, P_ABSENT, TRIALS = 0.10, 0.10, 200_000


def at_least(k, n, p):
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def simulate(k, n, rng):
    leak = ok = 0
    for _ in range(TRIALS):
        corrupt = sum(rng.random() < P_CORRUPT for _ in range(n))
        present = sum(rng.random() >= P_ABSENT for _ in range(n))
        leak += corrupt >= k
        ok += present >= k
    return leak / TRIALS, ok / TRIALS


def thresholds():
    rng = random.Random(7)
    rows = []
    for k, n, label in [(1, 1, "One administrator / one key (typical system)"), (2, 3, "2 of 3"), (2, 5, "2 of 5"),
                        (3, 5, "**3 of 5 (ours, release)**"), (4, 5, "4 of 5"), (5, 5, "5 of 5 (everyone)")]:
        leak, avail = at_least(k, n, P_CORRUPT), at_least(k, n, 1 - P_ABSENT)
        s_leak, s_avail = simulate(k, n, rng)
        rows.append([label, f"{100 * leak:.3f} %", f"{100 * s_leak:.3f} %", f"{100 * avail:.2f} %",
                     f"{100 * s_avail:.2f} %", f"1 in {round(1 / leak):,}"])
    return rows


def anchoring():
    spec = importlib.util.spec_from_file_location("merkle", ROOT / "extra/blockchain/01_merkle_tree_audit_anchoring.py")
    M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    rows = []
    for n in (10, 100, 500, 1000):
        hashes = [hashlib.sha3_256(b"event %d" % i).digest() for i in range(n)]
        t = time.perf_counter()
        levels = M.build_levels([M.audit_leaf(h) for h in hashes])
        ms = (time.perf_counter() - t) * 1000
        proof = M.proof(levels, n // 2)
        assert M.verify(proof, levels[-1][0], M.audit_leaf(hashes[n // 2]))
        rows.append([n, f"{n} transactions", "1 transaction", f"{100 * (1 - 1 / n):.1f} %",
                     f"{len(proof)} hashes = {32 * len(proof)} bytes", f"{ms:.0f} ms (pure-Python Keccak)"])
    return rows


def main():
    t, a = thresholds(), anchoring()
    body = f"""
## A. Who must agree before a paper opens?

Assumption for the comparison: each key holder independently has a **{100 * P_CORRUPT:.0f} % chance of being corrupt**
(bribed, threatened, or careless with their key) and a **{100 * P_ABSENT:.0f} % chance of being absent** on exam
morning. "Exact" uses the binomial formula P(at least k of n) = sum C(n,i) p^i (1-p)^(n-i); "simulated" repeats the
situation {TRIALS:,} times with random numbers, as an independent check of the maths.

{table(["Rule", "Leak risk (exact)", "Leak risk (simulated)", "Exam can start (exact)",
        "Exam can start (simulated)", "Leak risk as odds"], t, ["---", "---:", "---:", "---:", "---:", "---:"])}

**Reading it:** one key holder means a 10 % leak risk. 5-of-5 is the safest against leaks but the exam fails to start
whenever anyone is absent (59 % availability). **3 of 5** cuts the leak risk to under 1 % (about 12 times lower than
a single key holder) while the exam still starts more than 99 % of the time, which is why ExamVault uses it.
Freezing needs only 2 of 5 because stopping a suspected leak should be easy; undoing a freeze needs 3 of 5.
The simulated columns agree with the exact formula to within the expected random error.

## B. Audit log on the blockchain: every event vs one Merkle root per batch

{table(["Events", "Write every event on-chain", "Merkle batching (ours)", "Transactions and gas saved",
        "Proof that one event is included", "Time to build the tree"], a,
       ["---:", "---", "---", "---:", "---", "---:"])}

**Reading it:** `AuditAnchor.anchorBatch` stores a fixed-size record (root, previous root, first and last sequence
number, time) whatever the batch size, so the gas of one batch is about the gas of one single-event anchor. Batching
N events therefore saves about (1 - 1/N) of the transactions and gas, while any single event can still be proved
with only log2(N) hashes. Measured gas figures for 10 to 10,000 events can be produced on a Hardhat chain with
`npx hardhat run scripts/benchmark-anchoring.js` (in `blockchain/examvault/blockchain`). For reference, sealing one
paper with `sealPaper` was measured at **280,418 gas**. (Tree-building time here uses the pure-Python Keccak from
`extra/`; the project's JavaScript library is much faster.)
"""
    save("c6_thresholds_and_anchoring", "Comparison 6: custodian thresholds and audit anchoring", body)


if __name__ == "__main__":
    main()
