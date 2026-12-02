# Audit log where every line is linked to the one before and signed
# Real code in the project: aditya/examcrypto/events.py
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
# Every action (upload, release, login, failed try...) writes one line in the
# audit log. We want nobody, not even an admin, to be able to secretly change it.
#
# 1. Each line has a number (1, 2, 3...) - so a deleted line leaves a gap.
# 2. Each line stores the hash of the line before it - so lines are chained.
#    Change line 2 and its hash changes, so line 3 no longer matches.
# 3. Each line's hash is signed with a separate ML-DSA "audit key" - so even if
#    Rohan edits a line and recalculates all the hashes, the signatures will
#    not match.
# 4. Extra: batches of lines are also saved on the blockchain as one Merkle root
#    (see extra/blockchain/01_merkle_tree_audit_anchoring.py).
#
# Only safe fields go into the log (who, what, when, result). Passwords, keys
# and the PDF never go in.
#
# Ansh's AI reads this log to spot attacks, and Nayan's dashboard shows it.
#
# Example: Rohan tried to open CS301 at 09:40 (line 2, DENIED). Later he
# deletes that line. The check immediately says "missing or reordered event".
