# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: ML-DSA-65 (post-quantum digital signature)
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/signatures.py
#
# Run:  python extra/crypto/05_ml_dsa_65.py
# Needs: pip install "cryptography>=48"   (already installed by start.sh)

import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

CONTEXT = b"exam-crypto-cloud/manifest/v1"     # domain separation label


def key_id(public_key) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha3_256(raw).hexdigest()


def check(public_key, signature, message, label):
    try:
        public_key.verify(signature, message, CONTEXT)
        print(f"{label:<28}: VALID")
    except InvalidSignature:
        print(f"{label:<28}: INVALID -> refused")


def main():
    authority_private = MLDSA65PrivateKey.generate()          # Aditya's authority key
    authority_public = authority_private.public_key()
    trusted_key_id = key_id(authority_public)                 # pinned on the release side

    manifest = {"paper_id": "CS301", "version": 1, "release_at_utc": "2026-12-10T04:30:00Z",
                "ciphertext_sha3_256": "75afc2...", "signer_key_id": trusted_key_id}
    message = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()

    signature = authority_private.sign(message, CONTEXT)
    print("Signature size              :", len(signature), "bytes")
    check(authority_public, signature, message, "Original manifest")

    # Rohan edits the release time.
    edited = dict(manifest, release_at_utc="2026-12-10T03:30:00Z")
    check(authority_public, signature,
          json.dumps(edited, sort_keys=True, separators=(",", ":")).encode(), "Release time edited")

    # Rohan signs his own fake manifest with his own key.
    rohan_private = MLDSA65PrivateKey.generate()
    fake_sig = rohan_private.sign(message, CONTEXT)
    rohan_id = key_id(rohan_private.public_key())
    print(f"{'Rohan signs with own key':<28}: signer id matches pinned? {rohan_id == trusted_key_id}"
          " -> UNTRUSTED_SIGNER")
    check(authority_public, fake_sig, message, "Rohan's sig, real public key")

    # Same signature used in a different context is rejected (domain separation).
    try:
        authority_public.verify(signature, message, b"some-other-purpose")
    except InvalidSignature:
        print(f"{'Different context label':<28}: INVALID -> refused")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT A DIGITAL SIGNATURE IS
#   A signature proves two things about a message:
#     1. Authenticity: it was made by the owner of a specific private key.
#     2. Integrity: the message was not changed after signing.
#   sign(private_key, message) -> signature
#   verify(public_key, signature, message) -> valid / invalid
#   Anyone can verify with the public key; only the private key can sign.
#
# HASH vs SIGNATURE
#   Anyone can recompute a hash of an edited file, so a hash alone cannot prove who made
#   it. A signature can, because nobody else has the private key.
#
# WHAT ML-DSA IS
#   ML-DSA = Module-Lattice-based Digital Signature Algorithm, NIST FIPS 204 (August
#   2024), previously CRYSTALS-Dilithium. "65" means a 6 x 5 matrix: NIST security
#   category 3. RSA and ECDSA signatures would be forgeable by a quantum computer
#   (Shor's algorithm); ML-DSA is built on lattice problems believed to resist it.
#
# THE MATHS IN SIMPLE WORDS ("Fiat-Shamir with aborts")
#   Key generation:
#     public matrix A, small secret vectors s1, s2, and t = A*s1 + s2 (public).
#   Signing:
#     1. Pick a random masking vector y. Compute w = A*y (keep its "high bits").
#     2. Challenge c = hash(message, high bits of w), a sparse polynomial of +1/-1 values.
#     3. Response z = y + c*s1.
#     4. If z is too big (it could leak information about s1), throw it away and start
#        again: the "abort". On average a few tries are needed.
#     Signature = (c, z, hint). For ML-DSA-65 it is 3,309 bytes.
#   Verifying:
#     Compute A*z - c*t. Because z = y + c*s1 and t = A*s1 + s2, this equals A*y - c*s2,
#     whose high bits match w. Hash again and check that the challenge equals c.
#     Without s1, nobody can produce a small z that passes.
#
# CONTEXT STRING (domain separation)
#   FIPS 204 lets you sign with a context label. We use "exam-crypto-cloud/manifest/v1".
#   A signature made for a manifest can never be replayed as a signature for something
#   else, such as an audit event, which uses "exam-crypto-cloud/audit-event/v1"
#   and a separate audit key.
#
# PINNED SIGNER
#   A valid signature only proves "someone with SOME key signed this". Rohan can create
#   his own key pair and sign a fake manifest. So the release side PINS the trusted
#   authority key: the manifest's signer_key_id (SHA3-256 of the public key) must equal
#   the known one (check 1), and the signature must verify with that key (check 2).
#
# SIZES (ML-DSA-65)
#   public key 1,952 bytes | private key 4,032 bytes | signature 3,309 bytes
#
# HOW EXAMVAULT USES IT
#   - Manifest: paper ID, version, exam ID, release time, ML-KEM capsule, salt, nonce,
#     ciphertext fingerprint and signer key ID are serialised as canonical JSON (fixed key
#     order, no spaces, so the bytes are always the same) and signed.
#   - Audit events: every event in the hash-chained log is also signed, with a
#     separate ML-DSA-65 audit key.
#   - Release checks 1 (trusted signer) and 2 (signature valid) use this.
#
# EXAMPLE STORY
#   The signature is Aditya's official stamp on the label of the box. Rohan can rewrite
#   "10:00" to "09:00" on the label, but the stamp no longer matches. If he makes his own
#   stamp, Ayu sees it is not Aditya's known stamp and refuses.
# =====================================================================================
