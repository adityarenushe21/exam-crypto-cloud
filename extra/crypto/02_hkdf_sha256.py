# HKDF-SHA-256 - turns the ML-KEM secret into the AES key for one paper
# Real code in the project: aditya/examcrypto/kdf.py
# Run: python extra/crypto/02_hkdf_sha256.py

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf_library(secret, salt, info, length=32):
    # this is what the project uses
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def hkdf_by_hand(secret, salt, info, length=32):
    # same thing written by hand, just to show the two steps
    prk = hmac.new(salt, secret, hashlib.sha256).digest()          # step 1: extract
    out, block, i = b"", b"", 1
    while len(out) < length:                                        # step 2: expand
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def main():
    secret = os.urandom(32)        # comes from ML-KEM in the project
    salt = os.urandom(32)          # random, saved in the manifest
    info1 = b"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id=CS301|paper_version=1"
    info2 = b"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id=CS301|paper_version=2"

    key = hkdf_library(secret, salt, info1)
    print("AES key (library)   :", key.hex())
    print("AES key (by hand)   :", hkdf_by_hand(secret, salt, info1).hex())
    print("Version 2 key       :", hkdf_library(secret, salt, info2).hex())


if __name__ == "__main__":
    main()


# How it works
# ------------
# HKDF takes a secret and makes a clean key out of it. It has two steps:
#
# 1. Extract: mix the secret with a random salt using HMAC-SHA256.
# 2. Expand: mix again with a label ("info") to get the final 32-byte key.
#
# (HMAC is a hash that needs a key. Without the key nobody can work out the result.)
#
# Why not use the ML-KEM secret directly as the AES key?
# - The label has the paper ID and version in it, so every paper version gets
#   its own key. The CS301 v1 key can never be used for v2 or another paper.
# - Standards say a raw secret should always go through a KDF first.
#
# At release time the same secret, salt and label give exactly the same key, so
# the key itself is never stored anywhere.
#
# Example: ML-KEM gives a raw piece of gold, HKDF stamps it into a coin that
# says "CS301 version 1". That coin only fits that paper's lock.
