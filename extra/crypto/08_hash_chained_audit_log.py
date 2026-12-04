# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Audit log where every line is linked to the one before and signed
# Real code in the project: core_crypto/examcrypto/events.py
# Run: python extra/crypto/08_hash_chained_audit_log.py

import copy
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

START = "0" * 64
CTX = b"exam-crypto-cloud/audit-event/v1"


def body_hash(body):
    return hashlib.sha3_256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def add_event(log, key, **fields):
    prev = log[-1]["hash"] if log else START
    body = dict(fields, seq=len(log) + 1, prev=prev)
    h = body_hash(body)
    log.append(dict(body, hash=h, sig=key.sign(bytes.fromhex(h), CTX).hex()))


def check_log(log, public_key):
    prev = START
    for i, e in enumerate(log, start=1):
        if e["seq"] != i:
            return f"FAIL at line {i}: missing or reordered event"
        if e["prev"] != prev:
            return f"FAIL at line {i}: broken link"
        body = {k: v for k, v in e.items() if k not in ("hash", "sig")}
        if body_hash(body) != e["hash"]:
            return f"FAIL at line {i}: hash mismatch (event changed)"
        try:
            public_key.verify(bytes.fromhex(e["sig"]), bytes.fromhex(e["hash"]), CTX)
        except InvalidSignature:
            return f"FAIL at line {i}: bad signature"
        prev = e["hash"]
    return f"OK ({len(log)} events)"


def main():
    key = MLDSA65PrivateKey.generate()
    log = []
    add_event(log, key, action="UPLOAD", who="aditya", result="SUCCESS")
    add_event(log, key, action="RELEASE", who="rohan", result="DENIED")
    add_event(log, key, action="RELEASE", who="ayu", result="SUCCESS")
    pub = key.public_key()

    print("Untouched log            :", check_log(log, pub))

    edited = copy.deepcopy(log)
    edited[1]["result"] = "SUCCESS"                 # hide Rohan's failed try
    print("Line 2 edited            :", check_log(edited, pub))

    deleted = copy.deepcopy(log)
    del deleted[1]                                  # delete Rohan's line
    print("Line 2 deleted           :", check_log(deleted, pub))

    rebuilt = copy.deepcopy(edited)                 # edit + recompute all hashes
    prev = rebuilt[0]["hash"]
    for e in rebuilt[1:]:
        e["prev"] = prev
        e["hash"] = body_hash({k: v for k, v in e.items() if k not in ("hash", "sig")})
        prev = e["hash"]
    print("Edited + hashes rebuilt  :", check_log(rebuilt, pub))


if __name__ == "__main__":
    main()


# How it works
# ------------
# Goal
# - Nobody (not even admin) can secretly change the audit log.
#
# 3 protections
# 1. Line numbers 1, 2, 3 ... -> a deleted line leaves a gap.
# 2. Each line stores the previous line's hash -> lines are chained.
# 3. Each line is signed (ML-DSA audit key) -> rebuilt hashes still fail.
# 4. Bonus: batches are saved on the blockchain as a Merkle root.
#
# What goes in
# - Who, what, when, result, reason.
# - Never passwords, keys or the PDF.
#
# What the demo shows
# - Untouched log -> OK.
# - Line edited -> hash mismatch.
# - Line deleted -> missing event.
# - Edited + hashes rebuilt -> bad signature.
#
# Who uses it
# - Ansh's AI reads it. Nayan's dashboard shows it.
