# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: HKDF-SHA-256 (key derivation)
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/kdf.py
#
# Run:  python extra/crypto/02_hkdf_sha256.py

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf_library(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """What the project uses: the audited library version."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def hkdf_by_hand(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """The same algorithm written out (RFC 5869), only to show how it works."""
    # Step 1 - EXTRACT: squeeze the input into one strong pseudo-random key (PRK).
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    # Step 2 - EXPAND: stretch PRK into as many bytes as needed, bound to `info`.
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def main():
    shared_secret = os.urandom(32)          # in the project this comes from ML-KEM
    salt = os.urandom(32)                   # random, stored in the manifest
    info_v1 = b"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id=CS301|paper_version=1"
    info_v2 = b"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id=CS301|paper_version=2"

    k_lib = hkdf_library(shared_secret, salt, info_v1)
    k_hand = hkdf_by_hand(shared_secret, salt, info_v1)
    print("AES key (library)   :", k_lib.hex())
    print("AES key (by hand)   :", k_hand.hex())
    print("Both identical      :", k_lib == k_hand)

    k_other = hkdf_library(shared_secret, salt, info_v2)
    print("Version 2 key       :", k_other.hex())
    print("Different per paper :", k_other != k_lib)


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT IT IS
#   HKDF = HMAC-based Key Derivation Function (RFC 5869). It turns some secret input
#   into one or more clean, fixed-length keys. We use it with SHA-256.
#
# WHY WE NEED IT IF ML-KEM ALREADY GIVES 32 BYTES
#   1. Purpose binding: the key is tied to ONE paper and ONE version through `info`.
#      The CS301 v1 key can never be accidentally reused for CS301 v2 or another paper.
#   2. Good practice: never use a raw shared secret directly as an encryption key.
#      Standards (NIST SP 800-56C) say: pass it through a KDF first.
#   3. Extra randomness: a fresh 32-byte random salt per paper means even a repeated
#      secret would give a different key.
#
# THE TWO STEPS
#   EXTRACT:  PRK = HMAC-SHA256(key = salt, message = secret)
#     HMAC mixes the salt and secret so the output looks perfectly random even if the
#     input had some structure. Result: a 32-byte pseudo-random key (PRK).
#   EXPAND:   T1 = HMAC(PRK, info || 0x01)
#             T2 = HMAC(PRK, T1 || info || 0x02) ... until we have enough bytes.
#     We need 32 bytes (one AES-256 key), so T1 is enough.
#
# WHAT IS HMAC?
#   HMAC(key, msg) = SHA256((key XOR opad) || SHA256((key XOR ipad) || msg)).
#   A hash that needs a key. Without the key nobody can compute or predict the output.
#
# INPUTS IN EXAMVAULT
#   secret = 32 bytes from ML-KEM-768 encapsulation
#   salt   = 32 random bytes, stored (not secret) in the manifest as hkdf_salt_b64
#   info   = protocol label + paper_id + version, e.g.
#            "exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id=CS301|paper_version=1"
#   output = 32 bytes = the AES-256-GCM content key
#
# WHAT HAPPENS ON RELEASE
#   The release side decapsulates the same secret, reads the same salt and info from the
#   signed manifest, runs HKDF again and gets exactly the same AES key. Nothing secret is
#   ever stored: only the capsule and the salt, which are useless without the private key.
#
# EXAMPLE STORY
#   ML-KEM hands Aditya a raw gold bar (the secret). HKDF is the mint that stamps it into
#   a coin with "CS301, version 1" printed on it. That coin only fits the CS301 v1 lock.
# =====================================================================================
