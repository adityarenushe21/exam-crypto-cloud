# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# SHA3-256 - the fingerprint of the encrypted file
# Real code in the project: core_crypto/examcrypto/hashing.py
# Run: python extra/crypto/04_sha3_256.py

import hashlib


def fingerprint(data):
    return hashlib.sha3_256(data).hexdigest()


def main():
    real_file = b"...encrypted CS301 bytes..."
    saved = fingerprint(real_file)                  # this goes into the signed manifest
    print("Fingerprint          :", saved)
    print("Same file again      :", fingerprint(real_file) == saved)

    fake_file = b"...encrypted CS302 bytes..."     # Rohan swaps one character
    print("Rohan's fake file    :", fingerprint(fake_file))
    print("Matches the real one :", fingerprint(fake_file) == saved)

    changed_bits = bin(int(saved, 16) ^ int(fingerprint(fake_file), 16)).count("1")
    print("Bits that changed    :", changed_bits, "out of 256")


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - SHA3-256 = a hash = a fingerprint of a file.
# - Always 32 bytes. NIST standard FIPS 202.
#
# Rules of a good hash
# - Same file -> same fingerprint.
# - One letter changed -> totally different fingerprint (about half the bits flip).
# - Cannot go back from fingerprint to file.
#
# Hash is not encryption
# - No key. Cannot be undone. Only used to detect changes.
#
# Where we use it
# - Fingerprint of the encrypted file -> saved in the signed manifest.
# - Same fingerprint -> saved on the blockchain.
# - At release: hash the file again and compare (check 3).
#
# What the demo shows
# - Real file matches. Rohan's fake file does not.
#
# Note
# - Ethereum uses Keccak-256: very similar, but gives a different output.
