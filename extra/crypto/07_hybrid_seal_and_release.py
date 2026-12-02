# The full flow: seal a paper, then the six checks before release
# Real code in the project: aditya/examcrypto/pipeline.py
# Run: python extra/crypto/07_hybrid_seal_and_release.py
# This file joins files 01 to 05 into one small working example.

import hashlib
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


def canon(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def key_id(public_key):
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha3_256(raw).hexdigest()


def content_key(secret, salt, paper_id, version):
    info = f"exam-crypto-cloud|v1|aes-256-gcm-content-key|paper_id={paper_id}|paper_version={version}"
    return HKDF(hashes.SHA256(), 32, salt, info.encode()).derive(secret)


def aad(m):
    return (f"exam-crypto-cloud|v1|paper_id={m['paper_id']}|paper_version={m['version']}"
            f"|exam_id={m['exam_id']}|release_at_utc={m['release_at_utc']}").encode()


def seal(pdf, paper_id, exam_id, release_at_utc, release_public, authority_private):
    secret, capsule = release_public.encapsulate()                 # 1. ML-KEM
    salt = os.urandom(32)
    key = content_key(secret, salt, paper_id, 1)                   # 2. HKDF
    m = {"paper_id": paper_id, "version": 1, "exam_id": exam_id, "release_at_utc": release_at_utc,
         "kem_ciphertext": capsule.hex(), "hkdf_salt": salt.hex()}
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, pdf, aad(m))           # 3. AES-GCM
    m["nonce"] = nonce.hex()
    m["ciphertext_sha3_256"] = hashlib.sha3_256(ciphertext).hexdigest()   # 4. fingerprint
    m["signer_key_id"] = key_id(authority_private.public_key())
    signature = authority_private.sign(canon(m), CTX)              # 5. signature
    return ciphertext, {"manifest": m, "signature": signature.hex()}


def release(ciphertext, envelope, trusted_public, chain, now, release_private):
    m = envelope["manifest"]
    if m["signer_key_id"] != key_id(trusted_public):
        raise Refused("check 1 signer: not the trusted key")
    try:
        trusted_public.verify(bytes.fromhex(envelope["signature"]), canon(m), CTX)
    except InvalidSignature:
        raise Refused("check 2 signature: manifest was changed")
    if hashlib.sha3_256(ciphertext).hexdigest() != m["ciphertext_sha3_256"]:
        raise Refused("check 3 fingerprint: file was changed")
    if now < datetime.fromisoformat(m["release_at_utc"].replace("Z", "+00:00")):
        raise Refused("check 4 time: too early")
    if chain.get("status") != "Released" or chain.get("hash") != m["ciphertext_sha3_256"]:
        raise Refused("check 5 blockchain: not released on chain")
    if chain.get("approvals", 0) < 3:
        raise Refused("check 6 custodians: less than 3 of 5 approved")
    # all six passed, only now we use the private key
    secret = release_private.decapsulate(bytes.fromhex(m["kem_ciphertext"]))
    key = content_key(secret, bytes.fromhex(m["hkdf_salt"]), m["paper_id"], m["version"])
    try:
        return AESGCM(key).decrypt(bytes.fromhex(m["nonce"]), ciphertext, aad(m))
    except InvalidTag:
        raise Refused("decrypt failed")


def attempt(label, *args):
    try:
        print(f"{label:<32}: RELEASED -> {release(*args)[:20]!r}")
    except Refused as r:
        print(f"{label:<32}: REFUSED  -> {r}")


def main():
    release_key = MLKEM768PrivateKey.generate()
    aditya_key = MLDSA65PrivateKey.generate()
    trusted = aditya_key.public_key()

    ct, env = seal(b"%PDF CS301 End-Sem Paper", "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                   release_key.public_key(), aditya_key)
    fp = env["manifest"]["ciphertext_sha3_256"]
    print("Paper sealed. Opens at 10:00 IST.\n")

    t940 = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)     # 09:40 IST
    t1001 = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)    # 10:01 IST
    sealed = {"status": "Sealed", "hash": fp}
    released = {"status": "Released", "hash": fp, "approvals": 3}

    attempt("Try at 09:40", ct, env, trusted, sealed, t940, release_key)
    attempt("Try at 10:01, no approvals", ct, env, trusted, sealed, t1001, release_key)
    attempt("Rohan swaps the file", b"X" * len(ct), env, trusted, released, t1001, release_key)
    edited = {"manifest": dict(env["manifest"], release_at_utc="2026-12-10T03:00:00Z"),
              "signature": env["signature"]}
    attempt("Rohan edits the time", ct, edited, trusted, released, t940, release_key)
    rohan = MLDSA65PrivateKey.generate()
    fake = dict(env["manifest"], signer_key_id=key_id(rohan.public_key()))
    attempt("Rohan signs with his own key", ct, {"manifest": fake, "signature": rohan.sign(canon(fake), CTX).hex()},
            trusted, released, t1001, release_key)
    attempt("10:01 with 3 of 5 approvals", ct, env, trusted, released, t1001, release_key)


if __name__ == "__main__":
    main()


# How it works
# ------------
# Sealing (when Aditya uploads):
# 1. ML-KEM makes a secret and a capsule using the release public key.
# 2. HKDF turns the secret into the AES key for this paper.
# 3. AES-GCM encrypts the PDF.
# 4. SHA3-256 makes the fingerprint of the encrypted file.
# 5. All the details go into a manifest, which is signed with ML-DSA.
# 6. The encrypted file and the manifest go to S3. The PDF and the key are
#    never stored.
#
# Release (when Ayu clicks Release), six checks in this order:
# 1. Signer      - was it signed by our trusted key?
# 2. Signature   - is the signature still valid (nothing edited)?
# 3. Fingerprint - is the stored file the same file?
# 4. Time        - is it exam time yet?
# 5. Blockchain  - does the smart contract say "Released"?
# 6. Custodians  - did at least 3 of the 5 custodians approve?
# If any check fails, it stops there. The private key is only used after all
# six pass. Easy way to remember: "Sign, Sign, Print, Time, Chain, Team".
#
# (In the real code, checks 5 and 6 are one call to the smart contract, because
# the contract only says Released after 3 approvals. Here they are separate so
# you can see both.)
#
# Running this file shows each attack getting stopped at its check, and the
# correct release at 10:01 giving back the paper.
