# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AES-256-GCM - the fast lock that encrypts the PDF
# Real code in the project: core_crypto/examcrypto/aead.py
# Run: python extra/crypto/03_aes_256_gcm.py

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def try_open(key, nonce, data, aad):
    try:
        AESGCM(key).decrypt(nonce, data, aad)
        return "opened"
    except InvalidTag:
        return "REFUSED"


def main():
    key = AESGCM.generate_key(bit_length=256)     # comes from HKDF in the project
    paper = b"%PDF CS301 Question 1: Explain lattice cryptography"
    aad = b"paper_id=CS301|paper_version=1|release_at_utc=2026-12-10T04:30:00Z"
    nonce = os.urandom(12)                        # new random number every time

    locked = AESGCM(key).encrypt(nonce, paper, aad)
    print("Paper size         :", len(paper))
    print("Locked size        :", len(locked), "(paper + 16 byte tag)")
    print("Correct key        :", try_open(key, nonce, locked, aad))

    changed = bytearray(locked)
    changed[5] ^= 1                                # Rohan flips one bit
    print("One bit changed    :", try_open(key, nonce, bytes(changed), aad))
    print("Release time edited:", try_open(key, nonce, locked, aad.replace(b"04:30", b"03:30")))
    print("Wrong key          :", try_open(AESGCM.generate_key(bit_length=256), nonce, locked, aad))


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - AES-256 = the standard fast encryption (same key locks and unlocks).
# - GCM = adds a 16-byte tag that works like a tamper seal.
#
# Why we need it
# - It encrypts the actual PDF, fast, any size.
# - The tag catches any change, so a wrong paper is never given out.
#
# Two helpers
# - Nonce: 12 random bytes, new every time.
# - AAD: paper ID, version, exam ID, release time. Not secret, but sealed by the tag.
#
# What the demo shows
# - Correct key -> opened.
# - 1 bit changed -> REFUSED.
# - Release time edited -> REFUSED.
# - Wrong key -> REFUSED.
#
# Why 256-bit
# - A quantum computer roughly halves AES strength (Grover).
# - 256 -> about 128 bits = still safe. 128 -> about 64 = weak.
#
# Example
# - PDF in a safe. Label "CS301, opens 10:00" is part of the seal.
