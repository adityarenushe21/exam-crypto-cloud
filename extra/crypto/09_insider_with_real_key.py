# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Insider-proof: even someone with Aditya's REAL signing key cannot cheat
# Real code in the project: core_crypto/examcrypto/pipeline.py (check_chain_authorization)
# Run: python extra/crypto/09_insider_with_real_key.py
# Uses the seal / release functions from file 07.

import importlib.util
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

spec = importlib.util.spec_from_file_location("flow", Path(__file__).with_name("07_hybrid_seal_and_release.py"))
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)


def main():
    release_key = MLKEM768PrivateKey.generate()
    aditya_key = MLDSA65PrivateKey.generate()          # Rohan has stolen THIS key
    trusted = aditya_key.public_key()
    t940 = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)    # 09:40 IST
    t1001 = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)   # 10:01 IST

    # Aditya seals the real paper. The blockchain stores its fingerprint at this moment.
    ct, env = flow.seal(b"%PDF REAL CS301 paper", "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                        release_key.public_key(), aditya_key)
    chain_hash = env["manifest"]["ciphertext_sha3_256"]
    released = {"status": "Released", "hash": chain_hash, "approvals": 3}
    sealed = {"status": "Sealed", "hash": chain_hash}

    # Attack 1: Rohan makes a FAKE paper and signs it with the stolen real key.
    fake_ct, fake_env = flow.seal(b"%PDF ROHAN'S FAKE paper", "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                                  release_key.public_key(), aditya_key)
    flow.attempt("Fake paper, real signature", fake_ct, fake_env, trusted, released, t1001, release_key)

    # Attack 2: Rohan moves the time to 09:30 and re-signs with the stolen key.
    early = dict(env["manifest"], release_at_utc="2026-12-10T04:00:00Z")
    early_env = {"manifest": early, "signature": aditya_key.sign(flow.canon(early), flow.CTX).hex()}
    flow.attempt("Time moved, real signature", ct, early_env, trusted, sealed, t940, release_key)

    # Normal release still works.
    flow.attempt("Real paper at 10:01", ct, env, trusted, released, t1001, release_key)


if __name__ == "__main__":
    main()


# How it works
# ------------
# The worry
# - What if Rohan steals Aditya's real signing key?
# - Then checks 1 and 2 (signer, signature) will pass.
#
# Why he still fails
# - When the paper was sealed, its fingerprint and time went on the blockchain.
# - Nobody can change the blockchain record later. Not even with the real key.
#
# Attack 1: fake paper + real signature
# - Checks 1, 2, 3, 4 pass (his fake is signed and fingerprinted correctly).
# - Check 5 fails: his fake's fingerprint is not the one on the blockchain.
#
# Attack 2: earlier time + real signature
# - Checks 1-4 pass at 09:40 (he changed the time to 09:30).
# - Check 5 fails: the blockchain still says Sealed (it uses the real 10:00).
#
# Why this matters
# - Most systems trust a valid signature fully.
# - In ExamVault, a stolen key is not enough. The blockchain is a second lock.
# - Tested on the real code too: extratest/results/c3_attack_matrix_real_code.md.
