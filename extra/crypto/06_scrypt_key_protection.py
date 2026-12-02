# scrypt - protects the private key files with a passphrase
# Real code in the project: aditya/examcrypto/keystore.py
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
# The private keys are saved as files. If Rohan copies the keys folder, he still
# needs the passphrase to use them.
#
# But people choose weak passphrases, and a computer can try millions of guesses
# per second. scrypt fixes this by making every guess slow (tens of
# milliseconds) and memory hungry (about 32 MB each). For us it runs once at
# start-up. For Rohan, trying millions of guesses becomes impossible.
#
# The salt is 16 random bytes saved next to the keys. It makes sure two people
# with the same passphrase still get different keys.
#
# Steps in the project:
# 1. passphrase + salt -> scrypt -> strong password
# 2. that password encrypts the private key file (PKCS#8, AES-256)
#
# Note: for the demo, start.sh saves the passphrase in .examvault/passphrase so
# you do not have to type it. In a real system it would be typed in or kept in
# AWS KMS.
#
# Nayan's login code also uses scrypt, but for user passwords
# (see extra/access_control/01_scrypt_password_hashing.py).
