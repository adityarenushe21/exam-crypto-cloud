# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: AES-256-GCM (authenticated encryption)
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/aead.py
#
# Run:  python extra/crypto/03_aes_256_gcm.py

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    key = AESGCM.generate_key(bit_length=256)            # in the project: from HKDF
    paper = b"%PDF-1.7 CS301 Question 1: Explain lattice cryptography..."
    aad = (b"exam-crypto-cloud|v1|paper_id=CS301|paper_version=1"
           b"|exam_id=CS301-END|release_at_utc=2026-12-10T04:30:00Z")

    nonce = os.urandom(12)                               # 96 bits, NEW for every encryption
    sealed = AESGCM(key).encrypt(nonce, paper, aad)      # = ciphertext || 16-byte tag
    print("Plain length       :", len(paper))
    print("Sealed length      :", len(sealed), "(same + 16-byte tag)")
    print("Sealed bytes       :", sealed[:24].hex(), "...  (looks random)")

    print("Correct decrypt    :", AESGCM(key).decrypt(nonce, sealed, aad) == paper)

    # Attack 1: Rohan flips ONE bit of the ciphertext.
    tampered = bytearray(sealed)
    tampered[5] ^= 0x01
    try:
        AESGCM(key).decrypt(nonce, bytes(tampered), aad)
    except InvalidTag:
        print("1 bit flipped      : REFUSED (InvalidTag)")

    # Attack 2: Rohan changes the release time in the AAD to open early.
    try:
        AESGCM(key).decrypt(nonce, sealed, aad.replace(b"04:30", b"03:30"))
    except InvalidTag:
        print("AAD changed        : REFUSED (InvalidTag)")

    # Attack 3: wrong key (e.g. from a wrong ML-KEM secret).
    try:
        AESGCM(AESGCM.generate_key(bit_length=256)).decrypt(nonce, sealed, aad)
    except InvalidTag:
        print("Wrong key          : REFUSED (InvalidTag)")

    # Same paper, new nonce -> completely different ciphertext.
    again = AESGCM(key).encrypt(os.urandom(12), paper, aad)
    print("New nonce differs  :", again != sealed)


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT IT IS
#   AES = Advanced Encryption Standard (FIPS 197), a block cipher: it scrambles 16-byte
#   blocks with a key. AES-256 uses a 256-bit key and 14 rounds.
#   GCM = Galois/Counter Mode (NIST SP 800-38D). It turns AES into AUTHENTICATED
#   encryption: it both hides the data AND detects any change.
#
# INSIDE ONE AES BLOCK (each of the 14 rounds)
#   SubBytes    - every byte replaced via a fixed table (S-box): adds confusion
#   ShiftRows   - rows of the 4x4 byte grid rotated: spreads bytes across columns
#   MixColumns  - each column mixed with matrix maths: one byte affects four
#   AddRoundKey - XOR with a round key derived from the main key
#   After 14 rounds every output bit depends on every input bit and key bit.
#
# COUNTER MODE (the "C" in GCM) - the hiding part
#   AES encrypts a counter: AES(key, nonce || 1), AES(key, nonce || 2), ...
#   This makes a long random-looking "keystream". Ciphertext = plaintext XOR keystream.
#   So the output is exactly as long as the input. Works for any file size.
#
# GALOIS MAC (the "G") - the tamper-detection part
#   GHASH multiplies blocks of the AAD and ciphertext together in the finite field
#   GF(2^128) using a hash key H = AES(key, 0). The result, encrypted, is the 16-byte TAG.
#   On decrypt the tag is recomputed. If even one bit of ciphertext, AAD or tag changed,
#   the tags differ and decrypt() raises InvalidTag. No partial or wrong paper is ever
#   returned.
#
# NONCE (number used once), 96 bits
#   Must NEVER repeat with the same key: reusing it leaks the XOR of two plaintexts and
#   lets attackers forge tags. We use 12 fresh random bytes per paper AND a fresh key per
#   paper (from HKDF), so a repeat is practically impossible.
#
# AAD (Additional Authenticated Data)
#   Data that is NOT encrypted but IS protected by the tag. ExamVault puts the paper ID,
#   version, exam ID and release time in the AAD. If Rohan moves the encrypted file to a
#   different paper ID, or edits the release time, decryption fails.
#
# WHY AES IS STILL SAFE AGAINST QUANTUM COMPUTERS
#   Grover's algorithm can speed up brute force by a square root: 2^256 tries become
#   about 2^128. That is still far beyond any computer. That is why we chose AES-256,
#   not AES-128 (which would drop to about 2^64).
#
# HOW EXAMVAULT USES IT
#   seal:    key = HKDF(...) ; nonce = random 12 bytes ;
#            ciphertext.bin = AES-GCM-encrypt(key, nonce, PDF, AAD)
#   release: only after the six checks, recompute key, then AES-GCM-decrypt.
#   The nonce goes into the manifest (not secret). The key is never stored.
#
# EXAMPLE STORY
#   The PDF is locked in a safe (counter mode) with a tamper seal on the door (the tag).
#   The label on the door, "CS301, opens 10:00" (the AAD), is part of the seal: peel off
#   or rewrite the label and the seal shows it.
# =====================================================================================
