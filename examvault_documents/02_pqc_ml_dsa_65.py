# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | ML-DSA-65 - quantum-safe signature with a pinned signer (NIST FIPS 204) =====
# Description:
#   1. The exam authority signs the manifest (paper details + fingerprint).
#   2. Verification accepts only the one pinned key; any edit or a different key is refused.
#   3. Why: stops an insider from moving the release time or swapping the paper.
#   4. Result in project: sign 1.14 ms, verify 0.29 ms.
# Run: python examvault_documents/02_pqc_ml_dsa_65.py
# (A detailed step-by-step explanation is also at the bottom of this file.)

# ML-DSA-65 - the post-quantum digital signature (Aditya's "stamp")
# Real code in the project: core_crypto/examcrypto/signatures.py
# Run: python extra/crypto/05_ml_dsa_65.py

import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

CONTEXT = b"exam-crypto-cloud/manifest/v1"


def key_id(public_key):
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha3_256(raw).hexdigest()


def check(public_key, signature, data, label):
    try:
        public_key.verify(signature, data, CONTEXT)
        print(f"{label:<28}: VALID")
    except InvalidSignature:
        print(f"{label:<28}: INVALID")


def main():
    aditya_key = MLDSA65PrivateKey.generate()
    aditya_public = aditya_key.public_key()
    trusted_id = key_id(aditya_public)          # the release side only trusts this key

    manifest = {"paper_id": "CS301", "release_at_utc": "2026-12-10T04:30:00Z"}
    data = json.dumps(manifest, sort_keys=True).encode()
    signature = aditya_key.sign(data, CONTEXT)
    print("Signature size              :", len(signature), "bytes")
    check(aditya_public, signature, data, "Original manifest")

    edited = json.dumps(dict(manifest, release_at_utc="2026-12-10T03:30:00Z"), sort_keys=True).encode()
    check(aditya_public, signature, edited, "Release time edited")

    rohan_key = MLDSA65PrivateKey.generate()
    rohan_sig = rohan_key.sign(data, CONTEXT)
    print(f"{'Rohan signs with his key':<28}: trusted? {key_id(rohan_key.public_key()) == trusted_id}")
    check(aditya_public, rohan_sig, data, "Rohan's signature")

    try:
        aditya_public.verify(signature, data, b"something-else")
    except InvalidSignature:
        print(f"{'Used for something else':<28}: INVALID")


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - ML-DSA-65 = a post-quantum digital signature ("Aditya's stamp").
# - NIST standard FIPS 204 (2024). Earlier name: Dilithium.
#
# What a signature proves
# - Who made it (only the private key can sign).
# - Nothing was changed after signing.
#
# Hash vs signature
# - Anyone can hash an edited file again.
# - Only Aditya can sign. So a signature proves the author.
#
# What we sign
# - The manifest (paper ID, release time, fingerprint ...).
# - Every audit log line (with a separate audit key).
#
# Extra protections
# - Pinned signer: only one known key is trusted.
# - Context label: a manifest signature cannot be reused elsewhere.
#
# What the demo shows
# - Original -> VALID. Time edited -> INVALID.
# - Rohan's own key -> not trusted, INVALID.
#
# Cost
# - Signature = 3,309 bytes (bigger than RSA). Speed is fine.
