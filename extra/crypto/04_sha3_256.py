# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: SHA3-256 (fingerprint / hash)
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/hashing.py
#
# Run:  python extra/crypto/04_sha3_256.py

import hashlib
import hmac


def fingerprint(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def main():
    stored_file = b"...encrypted CS301 bytes..."
    signed_fp = fingerprint(stored_file)          # this value goes into the SIGNED manifest
    print("Fingerprint         :", signed_fp)
    print("Length              :", len(bytes.fromhex(signed_fp)), "bytes, always")

    # Same input -> same output.
    print("Recomputed matches  :", hmac.compare_digest(fingerprint(stored_file), signed_fp))

    # One character changed -> totally different output (avalanche effect).
    swapped = b"...encrypted CS302 bytes..."
    print("Rohan's swapped file:", fingerprint(swapped))
    print("Matches signed one  :", hmac.compare_digest(fingerprint(swapped), signed_fp),
          "-> release refused: CIPHERTEXT_DIGEST_MISMATCH")

    # Count how many of the 256 bits changed.
    a, b = int(signed_fp, 16), int(fingerprint(swapped), 16)
    print("Bits that changed   :", bin(a ^ b).count("1"), "of 256 (about half, as expected)")

    # SHA3-256 is NOT SHA-256 and NOT Ethereum's Keccak-256.
    print("SHA-256 of same data:", hashlib.sha256(stored_file).hexdigest()[:32], "... (different)")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT A HASH IS
#   A hash function turns ANY input (1 byte or 1 GB) into a fixed-size fingerprint.
#   SHA3-256 always gives 32 bytes (64 hex characters). Three properties matter:
#     1. Pre-image resistance: from the fingerprint you cannot find the input.
#     2. Second pre-image resistance: given a file, you cannot make a DIFFERENT file
#        with the same fingerprint.
#     3. Collision resistance: you cannot find ANY two files with the same fingerprint.
#   And the "avalanche effect": change one bit and about half the output bits flip.
#
# HASH vs ENCRYPTION
#   Encryption is reversible with a key. A hash is one-way: there is no key and no way
#   back. It is used to DETECT changes, not to hide data.
#
# HOW SHA3 WORKS: THE SPONGE (Keccak, NIST FIPS 202, 2015)
#   - State: 1,600 bits arranged as a 5 x 5 grid of 64-bit "lanes".
#   - The state is split into a "rate" part (1,088 bits for SHA3-256) and a hidden
#     "capacity" part (512 bits = twice the security level).
#   - ABSORB: the input is padded and cut into 1,088-bit blocks. Each block is XORed into
#     the rate part, then the whole state is scrambled by the permutation Keccak-f[1600].
#   - SQUEEZE: after the last block, the first 256 bits of the state are the output.
#   - Keccak-f has 24 rounds of five steps:
#       theta (mix columns), rho (rotate lanes), pi (move lanes),
#       chi (the only non-linear step, like an S-box), iota (add a round constant).
#   Because the capacity part is never output directly, attacks that worked on older
#   designs (length-extension on SHA-256) do not work on SHA3.
#
# SHA3-256 vs KECCAK-256 vs SHA-256
#   - SHA-256: older SHA-2 design (Merkle-Damgard), totally different internals.
#   - Keccak-256: the original Keccak used by Ethereum. Same sponge, but a different
#     padding byte, so outputs differ from SHA3-256.
#   - SHA3-256: the NIST-standard version. ExamVault uses SHA3-256 for paper
#     fingerprints; Harsh's smart contracts use Keccak-256 because that is what
#     Ethereum supports natively.
#
# QUANTUM SAFETY
#   Grover's algorithm reduces pre-image attacks on a 256-bit hash to about 2^128 work,
#   which is still safe. Hashes are considered quantum-resistant at this size.
#
# HOW EXAMVAULT USES IT
#   1. After encryption: ciphertext_sha3_256 = SHA3-256(ciphertext.bin).
#   2. The fingerprint is put in the manifest, and the manifest is SIGNED (ML-DSA-65).
#   3. The same fingerprint is recorded on Harsh's ExamVault contract (masterHash).
#   4. At release (check 3) the stored file is hashed again and compared, using a
#      constant-time compare so timing leaks nothing. Mismatch -> refused.
#   5. Key IDs (which public key signed) are also SHA3-256 of the raw public key.
#
# EXAMPLE STORY
#   The fingerprint is like a person's thumbprint for the file. Rohan can swap the file
#   in S3 for a fake one, but he cannot give the fake file the same thumbprint, and the
#   real thumbprint is protected by Aditya's signature and by the blockchain.
# =====================================================================================
