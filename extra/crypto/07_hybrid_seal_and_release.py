# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: the full hybrid pipeline - seal, then the six release checks
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/pipeline.py (seal_paper, release_paper)
#
# Run:  python extra/crypto/07_hybrid_seal_and_release.py
# This file joins files 01-05 into one working example in ~150 lines.

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CTX = b"exam-crypto-cloud/manifest/v1"


class Refused(Exception):
    pass


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def key_id(pub) -> str:
    return hashlib.sha3_256(pub.public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)).hexdigest()


def content_key(secret, salt, paper_id, version):
    info = f"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id={paper_id}|paper_version={version}"
    return HKDF(hashes.SHA256(), 32, salt, info.encode()).derive(secret)


def aad(m):
    return (f"exam-crypto-cloud|v1|paper_id={m['paper_id']}|paper_version={m['version']}"
            f"|exam_id={m['exam_id']}|release_at_utc={m['release_at_utc']}").encode()


# ------------------------------------------------------------------ SEAL (upload side)
def seal(pdf, paper_id, exam_id, release_at_utc, release_public, authority_private):
    secret, capsule = release_public.encapsulate()                    # ML-KEM-768
    salt = os.urandom(32)
    key = content_key(secret, salt, paper_id, 1)                      # HKDF-SHA-256
    m = {"paper_id": paper_id, "version": 1, "exam_id": exam_id, "release_at_utc": release_at_utc,
         "kem_ciphertext": capsule.hex(), "hkdf_salt": salt.hex()}
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, pdf, aad(m))              # AES-256-GCM
    m["nonce"] = nonce.hex()
    m["ciphertext_sha3_256"] = hashlib.sha3_256(ciphertext).hexdigest()   # SHA3-256
    m["signer_key_id"] = key_id(authority_private.public_key())
    signature = authority_private.sign(canon(m), CTX)                  # ML-DSA-65
    return ciphertext, {"manifest": m, "signature": signature.hex()}   # what goes to S3


# ---------------------------------------------------------------- RELEASE (six checks)
def release(ciphertext, envelope, trusted_public, chain, now, release_private):
    m, sig = envelope["manifest"], bytes.fromhex(envelope["signature"])
    if m["signer_key_id"] != key_id(trusted_public):
        raise Refused("check 1 trusted signer: UNTRUSTED_SIGNER")
    try:
        trusted_public.verify(sig, canon(m), CTX)
    except InvalidSignature:
        raise Refused("check 2 signature: SIGNATURE_INVALID")
    if not hmac.compare_digest(hashlib.sha3_256(ciphertext).hexdigest(), m["ciphertext_sha3_256"]):
        raise Refused("check 3 fingerprint: CIPHERTEXT_DIGEST_MISMATCH")
    if now < datetime.fromisoformat(m["release_at_utc"].replace("Z", "+00:00")):
        raise Refused("check 4 release time: RELEASE_TIME_NOT_REACHED")
    if chain.get("status") != "Released" or chain.get("hash") != m["ciphertext_sha3_256"]:
        raise Refused("check 5 on-chain record: CHAIN_NOT_RELEASED")
    if chain.get("approvals", 0) < 3:
        raise Refused("check 6 custodians: fewer than 3 of 5 approved")
    # Only now is the private key used.
    secret = release_private.decapsulate(bytes.fromhex(m["kem_ciphertext"]))
    key = content_key(secret, bytes.fromhex(m["hkdf_salt"]), m["paper_id"], m["version"])
    try:
        return AESGCM(key).decrypt(bytes.fromhex(m["nonce"]), ciphertext, aad(m))
    except InvalidTag:
        raise Refused("decrypt: DECRYPTION_AUTHENTICATION_FAILED")


def attempt(label, *args):
    try:
        pdf = release(*args)
        print(f"{label:<34}: RELEASED -> {pdf[:22]!r}")
    except Refused as r:
        print(f"{label:<34}: REFUSED  -> {r}")


def main():
    release_private = MLKEM768PrivateKey.generate()
    authority_private = MLDSA65PrivateKey.generate()
    trusted = authority_private.public_key()

    pdf = b"%PDF-1.7 CS301 End-Semester Question Paper"
    ct, env = seal(pdf, "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                   release_private.public_key(), authority_private)
    fp = env["manifest"]["ciphertext_sha3_256"]
    print("Sealed: ciphertext", len(ct), "bytes, fingerprint", fp[:16], "...\n")

    before = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)     # 09:40 IST
    after = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)      # 10:01 IST
    ok_chain = {"status": "Released", "hash": fp, "approvals": 3}

    attempt("09:40, chain not released", ct, env, trusted, {"status": "Sealed", "hash": fp}, before,
            release_private)
    attempt("10:01, chain still Sealed", ct, env, trusted, {"status": "Sealed", "hash": fp}, after,
            release_private)
    attempt("Rohan swapped the S3 file", b"X" * len(ct), env, trusted, ok_chain, after, release_private)
    edited = {"manifest": dict(env["manifest"], release_at_utc="2026-12-10T03:00:00Z"),
              "signature": env["signature"]}
    attempt("Rohan edited the release time", ct, edited, trusted, ok_chain, before, release_private)
    rohan = MLDSA65PrivateKey.generate()
    fake = dict(env["manifest"], signer_key_id=key_id(rohan.public_key()))
    attempt("Rohan signed his own manifest", ct, {"manifest": fake, "signature": rohan.sign(canon(fake),
            CTX).hex()}, trusted, ok_chain, after, release_private)
    attempt("10:01, 3 of 5 approved", ct, env, trusted, ok_chain, after, release_private)


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# THE DESIGN NAME
#   A post-quantum HYBRID (KEM-DEM) encryption scheme with signed manifests and
#   fail-closed release checks. KEM = ML-KEM-768 protects the key. DEM = AES-256-GCM
#   protects the data. SHA3-256 + ML-DSA-65 protect integrity and authenticity.
#   Remember it as LOCK + SEAL + CHECK.
#
# SEAL ORDER (what happens when Aditya uploads CS301.pdf)
#   1. ML-KEM-768 encapsulate to the release public key -> 32-byte secret + 1,088-byte capsule
#   2. HKDF-SHA-256(secret, random 32-byte salt, "...paper_id=CS301|paper_version=1") -> AES key
#   3. AES-256-GCM encrypt the PDF with a fresh 12-byte nonce. AAD = paper ID, version,
#      exam ID, release time (so these cannot be changed later)
#   4. SHA3-256 of the CIPHERTEXT -> fingerprint
#   5. Build the manifest (all public values above + fingerprint + signer key ID) and sign
#      its canonical JSON with ML-DSA-65
#   6. Store ciphertext.bin and manifest.json (S3, write-once). The PDF and the AES key
#      are never stored anywhere. The secret exists only in memory for a moment.
#
# RELEASE ORDER (fail closed: the FIRST failed check stops everything)
#   Mnemonic: "Sign, Sign, Print, Time, Chain, Team"
#   1. Signer    - manifest's signer_key_id equals the PINNED authority key
#   2. Signature - ML-DSA-65 signature over the manifest verifies
#   3. fingerPrint - SHA3-256 of the stored file equals the SIGNED fingerprint
#   4. Time      - now >= the SIGNED release time
#   5. Chain     - Harsh's ExamVault contract says Released, with the same fingerprint
#   6. Team      - at least 3 of the 5 custodians approved on the chain
#   Then and only then: unlock the ML-KEM private key, decapsulate, HKDF, AES-GCM decrypt.
#   (In the real code checks 5 and 6 come from one call to the contract, which only
#   reports Released after 3 of 5 approvals. They are listed separately here so each
#   rule is visible.)
#
# WHY THIS ORDER?
#   - Cheap, public checks first; the private key is touched LAST. A failed attempt never
#     even loads the secret key into memory.
#   - The time and fingerprint used are the SIGNED ones, so Rohan cannot change them.
#   - "Fail closed": any error, missing field or doubt means NO.
#
# WHAT THE DEMO OUTPUT SHOWS
#   09:40 -> refused at check 4.   10:01 but chain Sealed -> refused at check 5.
#   Swapped file -> check 3.   Edited time -> check 2.   Own signature -> check 1.
#   10:01 with 3 approvals -> released, the original PDF comes back.
#
# WHAT EACH ALGORITHM DEFENDS AGAINST
#   Stolen file from S3 ............ AES-256-GCM + ML-KEM (unreadable without private key)
#   Future quantum computer ........ ML-KEM, ML-DSA (lattice), AES-256, SHA3-256 (large sizes)
#   File swapped or corrupted ...... SHA3-256 fingerprint inside the signed manifest
#   Manifest edited ................ ML-DSA-65 signature + AAD binding
#   Fake manifest by attacker ...... pinned signer key ID
#   Opening early .................. signed release time + contract time lock
#   One insider acting alone ....... 3-of-5 custodian approval on the blockchain
# =====================================================================================
