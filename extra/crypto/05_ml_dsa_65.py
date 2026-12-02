# ML-DSA-65 - the post-quantum digital signature (Aditya's "stamp")
# Real code in the project: aditya/examcrypto/signatures.py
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
# A digital signature proves two things:
# 1. Who made the data (only the private key can sign).
# 2. Nobody changed it after signing.
# Anyone can check a signature with the public key.
#
# Hash vs signature: anyone can make a new hash of an edited file. But only
# Aditya can make a valid signature, because only he has the private key.
#
# What gets signed: the manifest, a small record saved next to each paper with
# the paper ID, release time, fingerprint and other details. If Rohan changes
# "10:00" to "09:00", the signature does not match any more.
#
# Pinned signer: Rohan could make his own key and sign a fake manifest. So the
# release side only trusts one known key (we compare the key ID). Rohan's key
# is not that one, so it is refused (UNTRUSTED_SIGNER).
#
# Context label: the signature is tied to the label "manifest". A signature made
# for a manifest cannot be reused for something else.
#
# Why ML-DSA? RSA and ECDSA signatures could be faked by a future quantum
# computer. ML-DSA (NIST FIPS 204, 2024) is based on lattice maths and is safe.
# The cost is size: a signature is 3,309 bytes.
#
# Example: it is like Aditya's official stamp on the label of the box.
