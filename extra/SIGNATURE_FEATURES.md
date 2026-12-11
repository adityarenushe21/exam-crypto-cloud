# Our 6 signature features

What makes ExamVault different, and where each feature is in the code.

Other exam-paper projects use blockchain. We combine 4 things in one working system:

- post-quantum encryption
- blockchain rules (time lock + 3 of 5 custodians)
- a signed audit log
- AI that watches for attacks and explains itself

---

## 1. Six-Gate Release

- The paper opens only if 6 checks pass, in order.
- 1 Signer, 2 Signature, 3 Fingerprint, 4 Time, 5 Blockchain, 6 Custodians.
- First failure = stop. Private key is used only at the end.
- Remember: "Sign, Sign, Print, Time, Chain, Team".

Where:
- Real code: `core_crypto/examcrypto/pipeline.py` (`release_paper`)
- Simple demo: `extra/crypto/07_hybrid_seal_and_release.py`
- Proof: `extratest/results/c3_attack_matrix_real_code.md`, `c4_release_checks_ablation.md`

## 2. Insider-proof

- Even with Aditya's real signing key, Rohan cannot swap the paper or open it early.
- Reason: the blockchain keeps the original fingerprint and time, which cannot be changed.

Where:
- Real code: `core_crypto/examcrypto/pipeline.py` (`check_chain_authorization`)
- Simple demo: `extra/crypto/09_insider_with_real_key.py`
- Proof: `extratest/results/c3_attack_matrix_real_code.md` (two "insider" rows)

## 3. Easy to stop, hard to undo

- 2 of 5 custodians can freeze a paper (fast reaction to a leak).
- 3 of 5 needed to unfreeze, reschedule, revoke or change custodians.
- Exam time can only be moved later, never earlier.

Where:
- Real code: `blockchain/examvault/blockchain/contracts/ExamVault.sol` (`propose`, `voteProposal`)
- Simple demo: `extra/blockchain/04_emergency_proposals_freeze.py`
- Proof: `blockchain/examvault/blockchain/test/ExamVault.test.js`

## 4. Quantum-safe audit trail

- Every action = one log line.
- Lines are numbered, chained by hash, and signed with ML-DSA.
- Batches are saved on the blockchain as one Merkle root.

Where:
- Real code: `core_crypto/examcrypto/events.py`, `blockchain/examvault/blockchain/contracts/AuditAnchor.sol`
- Simple demos: `extra/crypto/08_hash_chained_audit_log.py`, `extra/blockchain/01_merkle_tree_audit_anchoring.py`

## 5. Fair, explainable AI

- 3 detectors: 8 rules, Random Forest, Isolation Forest. Final score = the biggest.
- Every alert shows its reasons.
- Does not punish people working late (night false alarms 9.5% -> 0.7%).
- AI only suggests. An admin decides.

Where:
- Real code: `ai_detection/threatdetect/` (`rules.py`, `model.py`, `scoring.py`, `alerts.py`)
- Simple demos: `extra/ai/02` to `05`
- Proof: `extratest/results/c5_ai_detectors_and_fusion.md`

## 6. Private risk flags

- HIGH alerts are saved on the blockchain so they cannot be deleted.
- No names: only a salted hash.
- The university (has the salt) can still check during an investigation.

Where:
- Real code: `ai_detection/threatdetect/chainflag.py`, `AuditAnchor.sol` (`flagRisk`)
- Simple demo: `extra/ai/06_salted_risk_flags.py`

---

## One-line pitch

A paper that cannot be **read** before time, cannot be opened by **one** person,
cannot be **changed** without proof, and cannot be attacked without being **noticed**,
even by a quantum computer.

Remember: **R-O-C-N** (Read, One, Change, Notice).
