# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# HKDF-SHA-256 - turns the ML-KEM secret into the AES key for one paper
# Real code in the project: core_crypto/examcrypto/kdf.py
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
# What it is
# - HKDF = a "key maker". It turns a raw secret into a proper AES key.
# - Uses HMAC-SHA256 inside. Standard: RFC 5869.
#
# Why we need it
# - Each paper version gets its own key (the label has paper ID + version).
# - Standards say: never use a raw secret directly as a key.
#
# Steps
# 1. Extract: HMAC(salt, secret) -> a strong mixed value.
# 2. Expand: HMAC(that value, label) -> the 32-byte AES key.
#
# Inputs in ExamVault
# - secret = 32 bytes from ML-KEM
# - salt = 32 random bytes (saved in the manifest, not secret)
# - label = "...paper_id=CS301|paper_version=1"
#
# What the demo shows
# - Library result = hand-written result (same key).
# - Version 2 gets a different key.
#
# Example
# - ML-KEM gives raw gold. HKDF stamps it into a coin marked "CS301 v1".
