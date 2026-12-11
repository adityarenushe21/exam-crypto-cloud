# Comparison 3: attack matrix against the real ExamVault code

Every row is a separate, fresh run of the **real** `core_crypto/examcrypto` code: `PaperService.release` with real
ML-KEM-768 / ML-DSA-65 keys, write-once storage, the signed audit log, and `MockBlockchain` (which follows the
same rules as Harsh's `ExamVault.sol`: time lock, 3-of-5 approvals, freeze). Paper CS301 opens at 10:00 IST.

| Attack | Result (reason code) | Plaintext returned? | Defence that stopped it | Written to signed audit log |
| --- | --- | --- | --- | --- |
| Control: correct release at 10:01 after 3 of 5 approvals | `RELEASED` | **yes (correct)** | - | RELEASE_REQUEST / SUCCESS |
| Release at 09:40 (before exam time) | `RELEASE_TIME_NOT_REACHED` | no | Time lock (signed release time) | RELEASE_REQUEST / DENIED / RELEASE_TIME_NOT_REACHED |
| Release at 10:01, no custodian approvals | `CHAIN_NOT_RELEASED` | no | Blockchain: 3-of-5 rule | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Release at 10:01, only 2 of 5 approvals | `CHAIN_NOT_RELEASED` | no | Blockchain: 3-of-5 rule | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Release of a paper frozen by custodians | `CHAIN_PAPER_BLOCKED` | no | Blockchain: freeze | RELEASE_REQUEST / DENIED / CHAIN_PAPER_BLOCKED |
| Exam authority (uploader) clicks Release | `ROLE_NOT_ALLOWED` | no | Role-based access | RELEASE_REQUEST / DENIED / ROLE_NOT_ALLOWED |
| Administrator clicks Release | `ROLE_NOT_ALLOWED` | no | Role-based access | RELEASE_REQUEST / DENIED / ROLE_NOT_ALLOWED |
| Rohan swaps the encrypted file in storage | `CIPHERTEXT_DIGEST_MISMATCH` | no | SHA3-256 fingerprint | RELEASE_REQUEST / FAILED / CIPHERTEXT_DIGEST_MISMATCH |
| Rohan edits the release time in the manifest | `SIGNATURE_INVALID` | no | ML-DSA-65 signature | RELEASE_REQUEST / FAILED / SIGNATURE_INVALID |
| Rohan signs a manifest with his own key | `UNTRUSTED_SIGNER` | no | Pinned signer key | RELEASE_REQUEST / FAILED / UNTRUSTED_SIGNER |
| Insider with the REAL signing key moves the time earlier | `CHAIN_NOT_RELEASED` | no | Blockchain record (time) + AES-GCM AAD | RELEASE_REQUEST / DENIED / CHAIN_NOT_RELEASED |
| Insider with the REAL signing key swaps file and re-signs | `CHAIN_RECORD_MISMATCH` | no | Blockchain record (fingerprint) | RELEASE_REQUEST / FAILED / CHAIN_RECORD_MISMATCH |
| Paper not registered on the blockchain | `CHAIN_UNKNOWN_PAPER` | no | Blockchain record | RELEASE_REQUEST / FAILED / CHAIN_UNKNOWN_PAPER |
| Rohan has the file but not the release private key | `WRONG_RECIPIENT_KEY` | no | ML-KEM-768 (only the right private key opens it) | RELEASE_REQUEST / FAILED / WRONG_RECIPIENT_KEY |

## Result

- **13 of 13 attacks refused, 0 leaked any plaintext.** The control row shows the
  same code does release the paper when everything is correct, so the refusals are not a broken system.
- **More than one layer:** the two insider rows assume Rohan has stolen the real authority signing key, so the
  signature check passes. The blockchain record still stops him, because the on-chain fingerprint and release
  time were written when the paper was sealed and cannot be changed.
- **Every refusal is logged** with its reason code in the hash-chained, ML-DSA-signed audit log, where the AI
  module counts it (for example `RELEASE_TIME_NOT_REACHED` feeds the EARLY_RELEASE_PROBING rule).
