# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | ML-KEM-768 - quantum-safe key sharing (NIST FIPS 203) =====
# Description:
#   1. Creates a fresh 32-byte secret and locks it with the release public key (encapsulate).
#   2. Only the release private key can unlock it (decapsulate) - a wrong key gives a different secret.
#   3. Why: papers copied today stay safe even from future quantum computers.
#   4. Result in project: encapsulate 0.03 ms, decapsulate 0.05 ms.
# Run: python examvault_documents/01_pqc_ml_kem_768.py
# (A detailed step-by-step explanation is also at the bottom of this file.)

# ML-KEM-768 - the post-quantum "key wrapper"
# Real code in the project: core_crypto/examcrypto/kem.py
# Run: python extra/crypto/01_ml_kem_768.py

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey


def main():
    # Ayu's side (release service) makes a key pair once
    private_key = MLKEM768PrivateKey.generate()
    public_key = private_key.public_key()
    size = len(public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    print("Public key size    :", size, "bytes")

    # Aditya's side only has the public key.
    # It gets a secret (32 bytes) and a capsule that carries the secret.
    secret, capsule = public_key.encapsulate()
    print("Secret             :", len(secret), "bytes")
    print("Capsule            :", len(capsule), "bytes (saved with the paper)")

    # At exam time Ayu opens the capsule with the private key
    print("Receiver got same  :", private_key.decapsulate(capsule) == secret)

    # Rohan has the capsule but not the private key
    rohan_key = MLKEM768PrivateKey.generate()
    print("Rohan's wrong key  :", rohan_key.decapsulate(capsule) == secret)


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - ML-KEM-768 = a way to send a secret key safely using a public key.
# - NIST standard FIPS 203 (2024). Earlier name: Kyber.
# - "768" = the security level.
#
# Why we need it
# - AES needs a key. ML-KEM is how that key reaches the release side safely.
# - RSA can be broken by a future quantum computer. ML-KEM cannot (lattice maths).
#
# Steps
# 1. Ayu's side makes a public key and a private key.
# 2. Aditya's side uses the public key -> gets a 32-byte secret + a 1,088-byte capsule.
# 3. The capsule is saved with the paper. The secret goes to HKDF (file 02).
# 4. At exam time the private key opens the capsule -> same secret.
#
# What the demo shows
# - Right private key -> same secret (True).
# - Rohan's key -> a different, useless value (False).
#
# Example
# - The paper key is in a box. Only Ayu's private key opens the box.
# - Rohan copies the box from S3 and waits for a quantum computer. Still useless.
