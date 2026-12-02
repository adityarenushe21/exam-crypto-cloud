# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: scrypt passphrase stretching for private key files
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/keystore.py
#
# Run:  python extra/crypto/06_scrypt_key_protection.py

import hashlib
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

N, R, P = 2 ** 15, 8, 1          # same parameters as the project (about 32 MB of memory)


def stretch(passphrase: bytes, salt: bytes) -> bytes:
    key = hashlib.scrypt(passphrase, salt=salt, n=N, r=R, p=P, dklen=32, maxmem=128 * 1024 * 1024)
    return key.hex().encode("ascii")


def main():
    salt = os.urandom(16)            # stored next to the keys in key_protection.json (not secret)
    passphrase = b"correct horse battery staple"

    t = time.perf_counter()
    file_password = stretch(passphrase, salt)
    ms = (time.perf_counter() - t) * 1000
    print(f"One scrypt run      : {ms:.0f} ms (fine for us once, painful for an attacker a billion times)")

    # Save a private key encrypted with the STRETCHED password (PKCS#8 PEM).
    key = MLDSA65PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(file_password))
    print("Key file starts with:", pem.splitlines()[0].decode())

    # Load with the right passphrase.
    serialization.load_pem_private_key(pem, password=stretch(passphrase, salt))
    print("Right passphrase    : key unlocked")

    # Rohan copied the file and tries a guess.
    try:
        serialization.load_pem_private_key(pem, password=stretch(b"password123", salt))
    except ValueError:
        print("Wrong passphrase    : refused")

    guesses_per_sec = 1000 / max(ms, 1)
    print(f"Attacker speed      : about {guesses_per_sec:.0f} guesses/second per CPU core "
          "(a plain SHA-256 allows millions)")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# THE PROBLEM
#   The ML-KEM release private key and the ML-DSA signing private keys are saved as
#   files. If Rohan copies the keys/ folder, he must still not be able to use them.
#   So they are encrypted with a key that comes from a PASSPHRASE. But humans pick weak
#   passphrases, and a fast computer can try billions of guesses per second.
#
# THE IDEA: MAKE EACH GUESS EXPENSIVE ("key stretching")
#   scrypt (RFC 7914) is a password-based key derivation function that is deliberately
#   slow AND memory-hard. Each guess needs about 32 MB of RAM and tens of milliseconds.
#   For us: one run at start-up, unnoticeable.
#   For Rohan: billions of guesses become impossible, and GPUs or custom chips cannot
#   cheat, because they do not have that much fast memory per guess.
#
# HOW SCRYPT WORKS (simplified)
#   1. PBKDF2-HMAC-SHA256(passphrase, salt) -> a starting block B.
#   2. ROMix (the memory-hard part):
#        - Fill a big table V of N = 32,768 entries: V[0] = B, V[i] = BlockMix(V[i-1]).
#          With r = 8 each entry is 1 KB, so the table is about 32 MB.
#        - Then N times: pick an entry j chosen by the current value (unpredictable),
#          X = BlockMix(X XOR V[j]).
#      Because j depends on data, you cannot skip storing the table without redoing lots
#      of work. BlockMix uses the Salsa20/8 core as its mixing function.
#   3. PBKDF2 again over the result -> the final 32-byte key.
#   N = cost (memory and time), r = block size, p = parallel lanes.
#
# THE SALT
#   16 random bytes stored with the keys (key_protection.json). Two people with the same
#   passphrase get different keys, and pre-computed "rainbow tables" are useless.
#
# WHY TWO LAYERS IN THE PROJECT
#   The library's PKCS#8 file encryption uses PBKDF2 with only 2,048 iterations and this
#   cannot be raised. So the project first stretches the passphrase with scrypt and then
#   uses the scrypt output as the PKCS#8 password (AES-256 encrypted PEM file).
#
# DEMO vs PRODUCTION
#   The one-command start (start.sh) saves the passphrase in .examvault/passphrase so the
#   demo starts without typing. In production the passphrase would be typed at start or the
#   keys would live in AWS KMS or a hardware security module (HSM), with the signing key and
#   the release key in separate stores.
#
# NOTE: Nayan's module also uses scrypt, but for LOGIN PASSWORDS
#   (see extra/access_control/01_scrypt_password_hashing.py). Same algorithm, different job.
#
# EXAMPLE STORY
#   The key file is a safe. The passphrase is the combination. scrypt makes every turn of
#   the dial take one second and need a heavy tool, so Rohan cannot try every combination.
# =====================================================================================
