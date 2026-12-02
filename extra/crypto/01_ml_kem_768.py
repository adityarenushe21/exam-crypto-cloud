# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: ML-KEM-768 (post-quantum key encapsulation)
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/kem.py
#
# Run:  python extra/crypto/01_ml_kem_768.py
# Needs: pip install "cryptography>=48"   (already installed by start.sh)

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives import serialization


def main():
    # 1. The RELEASE SERVICE (Ayu's side) creates a key pair once.
    release_private = MLKEM768PrivateKey.generate()
    release_public = release_private.public_key()
    pub_bytes = release_public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print("Release public key :", len(pub_bytes), "bytes (anyone may have this)")

    # 2. The UPLOAD SIDE (Aditya) only has the public key.
    #    encapsulate() returns a fresh 32-byte secret AND a capsule that hides it.
    shared_secret_sender, capsule = release_public.encapsulate()
    print("Shared secret      :", len(shared_secret_sender), "bytes ->", shared_secret_sender.hex()[:32], "...")
    print("Capsule (KEM ct)   :", len(capsule), "bytes (stored in the manifest, not secret)")

    # 3. At exam time the RELEASE SIDE opens the capsule with the private key.
    shared_secret_receiver = release_private.decapsulate(capsule)
    print("Receiver got same  :", shared_secret_receiver == shared_secret_sender)

    # 4. Rohan (attacker) has the capsule and the public key but NOT the private key.
    rohan_private = MLKEM768PrivateKey.generate()
    rohan_guess = rohan_private.decapsulate(capsule)  # ML-KEM never errors; it returns garbage
    print("Rohan's wrong key  :", rohan_guess == shared_secret_sender, "(he gets a useless random value)")

    # 5. Each encapsulation is fresh, even with the same public key.
    s2, c2 = release_public.encapsulate()
    print("Second run differs :", s2 != shared_secret_sender and c2 != capsule)


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT IT IS
#   ML-KEM = Module-Lattice-based Key Encapsulation Mechanism. NIST standard FIPS 203
#   (August 2024). It was known as CRYSTALS-Kyber during the competition.
#   "768" is the parameter set: roughly as strong as AES-192, NIST security category 3.
#
# THE PROBLEM IT SOLVES
#   AES is fast but both sides need the SAME key. How does Aditya give Ayu that key
#   without anyone else seeing it? Old answer: RSA or Diffie-Hellman/ECC. A large quantum
#   computer running Shor's algorithm would break both. ML-KEM is built on a lattice
#   problem for which no fast quantum algorithm is known.
#
# KEM vs ENCRYPTION
#   A KEM does not encrypt your message. It only creates a random shared secret and a
#   "capsule" (ciphertext) that carries it:
#       encapsulate(public_key)            -> (shared_secret, capsule)
#       decapsulate(private_key, capsule)  -> shared_secret
#   We then use that secret (through HKDF) as the AES key. This is the "KEM-DEM" or
#   hybrid design: KEM for the key, DEM (data encapsulation = AES-GCM) for the file.
#
# THE MATHS IN SIMPLE WORDS (Module Learning With Errors, MLWE)
#   - Work with polynomials of 256 coefficients, every coefficient modulo q = 3329.
#   - Private key: a vector s of small random polynomials.
#   - Public key: a random matrix A (3x3 for ML-KEM-768) and t = A*s + e,
#     where e is a small random "error" (noise).
#   - Without the noise, finding s from A and t is easy linear algebra.
#     WITH the noise, it becomes the Learning-With-Errors problem, believed hard even
#     for quantum computers.
#   - Encapsulate: pick fresh small random r, e1, e2 and a random message m, compute
#         u = A^T * r + e1
#         v = t^T * r + e2 + encode(m)
#     The capsule is (u, v), compressed to 1,088 bytes.
#   - Decapsulate: compute v - s^T * u. All the small noise terms nearly cancel and what
#     remains is close to encode(m), so m is recovered by rounding.
#   - The shared secret is a hash of m (and of the public key / capsule).
#
# WHY THE WRONG KEY GIVES "GARBAGE" AND NOT AN ERROR
#   ML-KEM uses the Fujisaki-Okamoto transform: after decapsulating it re-encrypts and
#   checks the capsule. If the check fails it returns a pseudo-random value derived from a
#   hidden secret ("implicit rejection"). An attacker therefore learns nothing from error
#   messages. In our project a wrong secret leads to a wrong AES key, and AES-GCM then
#   refuses to decrypt (tag mismatch).
#
# SIZES (ML-KEM-768)
#   public key 1,184 bytes | private key 2,400 bytes | capsule 1,088 bytes | secret 32 bytes
#
# HOW EXAMVAULT USES IT
#   1. init-keys creates the release key pair once (private key saved scrypt-protected).
#   2. When Aditya seals a paper: encapsulate(release_public) -> secret + capsule.
#   3. The capsule goes into the signed manifest; the secret goes into HKDF.
#   4. At release, only AFTER the six checks pass, the private key is unlocked and
#      decapsulate() recovers the secret.
#
# EXAMPLE STORY
#   Aditya puts CS301 in a box locked by a padlock that only Ayu's key opens. ML-KEM is
#   that padlock, but for a small 32-byte secret, not the whole PDF.
#   Rohan copies the capsule from S3 today and waits for a quantum computer
#   ("harvest now, decrypt later"). Lattice maths means he still cannot open it.
# =====================================================================================
