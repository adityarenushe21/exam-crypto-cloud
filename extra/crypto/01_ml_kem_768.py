# ML-KEM-768 - the post-quantum "key wrapper"
# Real code in the project: aditya/examcrypto/kem.py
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
# The PDF is locked with AES (a normal fast lock). The problem is: how do we give
# the AES key to the release side safely? ML-KEM solves that.
#
# 1. Ayu's side makes two keys: a public key (anyone can see it) and a private
#    key (kept secret).
# 2. When Aditya uploads a paper, the system uses the public key to make a
#    random 32-byte secret and a "capsule" (1,088 bytes) that hides it.
# 3. The capsule is saved with the paper. The secret is used to make the AES key.
# 4. Only the private key can open the capsule and get the same secret back.
#    A wrong key just gives a random useless value.
#
# Why ML-KEM and not RSA?
# RSA can be broken by a big quantum computer in future. Someone could copy our
# encrypted papers today and open them later ("harvest now, decrypt later").
# ML-KEM is based on lattice maths, which quantum computers cannot break easily.
# It is a NIST standard (FIPS 203, 2024). "768" is the security level.
#
# Example: Aditya puts the paper's key in a box that only Ayu's key can open.
# Rohan steals the box from S3, but without Ayu's private key it is useless.
