# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# scrypt - protects the private key files with a passphrase
# Real code in the project: core_crypto/examcrypto/keystore.py
# Run: python extra/crypto/06_scrypt_key_protection.py

import hashlib
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey


def stretch(passphrase, salt):
    # same settings as the project: N=2^15, r=8 -> about 32 MB of memory per try
    key = hashlib.scrypt(passphrase, salt=salt, n=2 ** 15, r=8, p=1, dklen=32, maxmem=128 * 1024 * 1024)
    return key.hex().encode()


def main():
    salt = os.urandom(16)
    passphrase = b"correct horse battery staple"

    start = time.perf_counter()
    file_password = stretch(passphrase, salt)
    print(f"One scrypt run      : {(time.perf_counter() - start) * 1000:.0f} ms")

    key = MLDSA65PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(file_password))
    print("Key file starts with:", pem.splitlines()[0].decode())

    serialization.load_pem_private_key(pem, password=stretch(passphrase, salt))
    print("Right passphrase    : key unlocked")
    try:
        serialization.load_pem_private_key(pem, password=stretch(b"password123", salt))
    except ValueError:
        print("Wrong passphrase    : refused")


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - scrypt = makes a passphrase into a strong key, slowly on purpose.
# - Standard: RFC 7914.
#
# Why we need it
# - Private keys are saved as files.
# - If Rohan copies the files, he still needs the passphrase.
# - scrypt makes every guess slow (tens of ms) and memory-heavy (about 32 MB).
#
# Steps
# 1. passphrase + 16-byte random salt -> scrypt -> strong password.
# 2. That password encrypts the key file (AES-256, PKCS#8).
#
# What the demo shows
# - Right passphrase -> key unlocked.
# - Wrong passphrase -> refused.
#
# Note
# - Demo saves the passphrase in .examvault/passphrase (for convenience).
# - Real use: type it in, or keep keys in AWS KMS.
