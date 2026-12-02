# Comparison 4: ablation of the release checks

Paper CS301 opens at 10:00 IST. Eight attacks are run against the release logic with real post-quantum keys.
"LEAK" = the real paper came out when it should not; "FAKE" = a wrong or forged paper was accepted as genuine.
Control check: a correct release at 10:01 with 3 approvals gives **the real paper**.

## A. Which single check can stop each attack on its own?

| Attack | 1 Signer | 2 Signature | 3 Fingerprint | 4 Time | 5 Chain record | 6 3-of-5 | 7 AES-GCM tag | Layers that stop it |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| A1 Open at 09:40, chain still Sealed | · | · | · | ✅ | ✅ | ✅ | · | 3 |
| A2 Open at 10:01, no approvals yet | · | · | · | · | ✅ | ✅ | · | 2 |
| A3 Open at 10:01, only 2 approvals (chain says Released by mistake) | · | · | · | · | · | ✅ | · | 1 |
| A4 Swap/corrupt the stored file | · | · | ✅ | · | · | · | ✅ | 2 |
| A5 Edit release time to 09:30, open at 09:40 | · | ✅ | · | · | ✅ | ✅ | ✅ | 4 |
| A6 Outsider replaces paper with own fake, signs with own key | ✅ | ✅ | · | · | ✅ | · | · | 3 |
| A7 Insider (real signing key) replaces paper with a fake | · | · | · | · | ✅ | · | · | 1 |
| A8 Insider (real signing key) moves time to 09:30, opens 09:40 | · | · | · | · | ✅ | ✅ | ✅ | 3 |

## B. Ablation: switch off ONE check and run all eight attacks again

| Configuration | Attacks refused | Attacks that now succeed (what happens) |
| --- | --- | --- |
| **none (full system)** | 8/8 | - |
| without 1 Signer | 8/8 | - |
| without 2 Signature | 8/8 | - |
| without 3 Fingerprint | 8/8 | - |
| without 4 Time | 8/8 | - |
| without 5 Chain record | 7/8 | A7 (FAKE) |
| without 6 3-of-5 | 7/8 | A3 (LEAK) |
| without 7 AES-GCM tag | 8/8 | - |

## C. Switch off TWO checks at once

Of the 21 possible pairs, **12** let at least one attack through:

| Checks removed | Attacks that now succeed |
| --- | --- |
| 1 Signer + 5 Chain record | A7 (FAKE) |
| 1 Signer + 6 3-of-5 | A3 (LEAK) |
| 2 Signature + 5 Chain record | A7 (FAKE) |
| 2 Signature + 6 3-of-5 | A3 (LEAK) |
| 3 Fingerprint + 5 Chain record | A7 (FAKE) |
| 3 Fingerprint + 6 3-of-5 | A3 (LEAK) |
| 3 Fingerprint + 7 AES-GCM tag | A4 (FAKE) |
| 4 Time + 5 Chain record | A7 (FAKE) |
| 4 Time + 6 3-of-5 | A3 (LEAK) |
| 5 Chain record + 6 3-of-5 | A2 (LEAK), A3 (LEAK), A7 (FAKE) |
| 5 Chain record + 7 AES-GCM tag | A7 (FAKE) |
| 6 3-of-5 + 7 AES-GCM tag | A3 (LEAK) |

Most of these pairs contain check 5 or 6, which already have no backup for A7 and A3. Among the pairs that
contain neither, only **3 Fingerprint + 7 AES-GCM tag**
lets an attack through.

## What this shows (honest reading of the tables)

1. **With all checks on, all 8 attacks are refused**, and the correct release still works (control).
2. **The checks overlap on purpose.** Removing any ONE of checks 1, 2, 3, 4 or 7 still refuses all 8 attacks,
   because each of those attacks is also caught by another layer (table A). A single bug or misconfiguration
   therefore does not open the paper. Table C shows where the overlap ends: certain PAIRS of missing checks do
   let attacks through.
3. **Two checks have no backup in this model:** the blockchain record (5) is the only defence against an insider
   who has the real signing key and substitutes a fake paper (A7), and the 3-of-5 count (6) is the only defence
   if the chain wrongly reported Released with 2 approvals (A3). In the real system the 3-of-5 count is enforced
   inside the smart contract itself, which cannot report Released with fewer than 3 approvals.
4. **Why keep the overlapping checks?** (a) Checks 1-4 run BEFORE the private key is touched and before the
   network is used, so most bad requests fail cheaply and early. (b) Each gives a precise reason code
   (UNTRUSTED_SIGNER, SIGNATURE_INVALID, ...) for the audit log and the AI. (c) They still protect the paper if
   the blockchain or its gateway is wrong, down, or compromised.
