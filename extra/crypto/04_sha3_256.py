# SHA3-256 - the fingerprint of the encrypted file
# Real code in the project: aditya/examcrypto/hashing.py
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
# A hash turns any file into a short fixed-size code, like a fingerprint.
# SHA3-256 always gives 32 bytes (64 hex letters).
#
# - Same file  -> same fingerprint, every time.
# - Change even one letter -> a completely different fingerprint
#   (about half of the 256 bits change).
# - You cannot get the file back from the fingerprint, and you cannot make a
#   fake file with the same fingerprint.
#
# Hash is not encryption: there is no key and no way to undo it. It is only used
# to check if something was changed.
#
# In ExamVault the fingerprint of the encrypted file is saved in the signed
# manifest and also on the blockchain. At release, the file is hashed again.
# If it does not match, the release stops (CIPHERTEXT_DIGEST_MISMATCH).
#
# SHA3 is the newest NIST hash standard (FIPS 202). It works differently from
# the older SHA-256. Ethereum uses Keccak-256, which is almost the same as SHA3
# but gives different output.
#
# Example: Rohan swaps the file in S3. The new file's fingerprint does not match
# the one Aditya signed, so the system knows straight away.
