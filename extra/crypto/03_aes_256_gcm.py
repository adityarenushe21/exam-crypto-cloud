# AES-256-GCM - the fast lock that encrypts the PDF
# Real code in the project: aditya/examcrypto/aead.py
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
# AES is the standard encryption used everywhere (banks, WhatsApp, HTTPS).
# The same key locks and unlocks. We use a 256-bit key.
#
# GCM mode adds a 16-byte "tag", like a tamper seal. When opening, the tag is
# checked first. If even one bit of the file was changed, it refuses to open
# instead of giving a wrong paper.
#
# Two small helpers:
# - Nonce: a new random 12-byte number for every encryption, so the same paper
#   never looks the same twice.
# - AAD: extra info (paper ID, version, exam ID, release time) that is not
#   secret but is protected by the tag. If Rohan changes the release time, the
#   paper will not open.
#
# Why 256-bit? A quantum computer could make brute force faster (Grover's
# algorithm), roughly halving the strength. 256 bits becomes about 128, which is
# still impossible to break. 128-bit AES would drop to about 64, which is weak.
#
# Example: the PDF goes into a safe with a seal on the door. The label on the
# door ("CS301, opens 10:00") is part of the seal, so it cannot be changed.
