# Extra tests - proof that we ran every test, and comparisons

This folder has two things:

1. **Proof of testing.** [proof/TEST_PROOF.md](proof/TEST_PROOF.md) lists every single test case with
   PASS/FAIL and how long it took. The full console output of each test run is in [proof/raw/](proof/raw/).
2. **Comparisons.** [COMPARISON_REPORT.md](COMPARISON_REPORT.md) compares what we chose with other options,
   using real measurements.

All of these files are made by scripts, so anyone can run them again and get their own results.

## How to run

```
python extratest/run_tests_with_proof.py     # runs every test and writes proof/
python extratest/run_comparisons.py          # runs the 6 comparisons (takes about 4 minutes)
```

To include the 27 smart contract tests, first run `./start.sh --real-chain` once (it installs Hardhat),
then run `python extratest/run_tests_with_proof.py --hardhat`.

## Test results

| Part | Who | Tests | Result |
| --- | --- | ---: | --- |
| Crypto, S3 storage, release | Aditya | 121 | all pass |
| AI threat detection | Aditya | 31 | all pass |
| Login and dashboard | Aditya | 35 | all pass |
| Blockchain gateway | Harsh | 12 | all pass |
| ChronoSeal library | Harsh | 7 | all pass |
| The extra/ files | Team | 81 | all pass |
| **Total** | | **287** | **287 pass** |
| Smart contracts on Hardhat | Harsh | 27 | needs Hardhat, see above |

Note: on the machine that made the saved proof, npm could not download packages. So the 27 Hardhat
tests could not run there, and the two small Node test sets used a local copy of their one package
(`@noble/hashes`) instead of downloading it.

## The 6 comparisons

1. **Post-quantum vs normal crypto.** ML-KEM and ML-DSA vs RSA, ECDSA, Ed25519, X25519.
   Only ours are safe from quantum computers. They add about 4.4 KB per paper and are about as fast.
2. **Ciphers, hashes, passwords.** AES-256 vs AES-128 vs ChaCha20, SHA3 vs SHA-256 vs MD5,
   and scrypt vs plain hashing. scrypt makes password guessing tens of thousands of times slower.
3. **Attacks on the real code.** 13 different attacks against the real release code.
   All 13 were stopped, no paper leaked, and every try was written to the audit log.
4. **Turning checks off.** We switched off the release checks one by one and two at a time.
   With all checks on, every attack is stopped. Most attacks are stopped by two or more checks.
5. **AI detectors.** Rules vs Isolation Forest vs Random Forest, and ways of combining them.
   Combined, they catch all 36 test attacks. Removing the time features cut false alarms on
   night workers from about 9% to about 0.1%. Grouping cut the alerts to review by about 80%.
   (Averaging the scores gave fewer false alarms but missed a few attacks, so we kept "biggest score".)
6. **3 of 5 custodians and Merkle batching.** One key holder: 10% leak risk. 3 of 5: under 1%,
   and the exam still starts 99% of the time. Saving one Merkle root per batch instead of every
   log line saves almost all of the blockchain transactions.

All AI numbers use made-up (synthetic) data, because real attack logs from a university are not
available. They show the method works, not real-world accuracy.
