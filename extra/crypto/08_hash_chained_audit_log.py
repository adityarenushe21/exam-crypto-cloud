# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: signed, hash-chained audit log
# Part of: secure upload, post-quantum encryption and cloud storage (Aditya Renushe)
# Real project code: aditya/examcrypto/events.py (JsonlEventSink, verify_chain)
#
# Run:  python extra/crypto/08_hash_chained_audit_log.py

import copy
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

GENESIS = "0" * 64
CTX = b"exam-crypto-cloud/audit-event/v1"


def body_hash(body: dict) -> str:
    return hashlib.sha3_256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, signer):
        self.signer, self.events, self.prev = signer, [], GENESIS

    def emit(self, **fields):
        body = dict(fields, seq=len(self.events) + 1, prev_hash=self.prev)
        h = body_hash(body)
        self.events.append(dict(body, event_hash=h, signature=self.signer.sign(bytes.fromhex(h), CTX).hex()))
        self.prev = h


def verify_chain(events, public_key):
    prev, seq = GENESIS, 1
    for e in events:
        if e["seq"] != seq:
            return f"FAIL at seq {seq}: missing or reordered event"
        if e["prev_hash"] != prev:
            return f"FAIL at seq {seq}: broken chain link"
        body = {k: v for k, v in e.items() if k not in ("event_hash", "signature")}
        if body_hash(body) != e["event_hash"]:
            return f"FAIL at seq {seq}: hash mismatch (event modified)"
        try:
            public_key.verify(bytes.fromhex(e["signature"]), bytes.fromhex(e["event_hash"]), CTX)
        except InvalidSignature:
            return f"FAIL at seq {seq}: bad signature"
        prev, seq = e["event_hash"], seq + 1
    return f"OK ({len(events)} events)"


def main():
    audit_key = MLDSA65PrivateKey.generate()
    log = AuditLog(audit_key)
    log.emit(event_type="UPLOAD", actor_id="aditya", result="SUCCESS", paper_id="CS301")
    log.emit(event_type="RELEASE_REQUEST", actor_id="rohan", result="DENIED",
             reason_code="RELEASE_TIME_NOT_REACHED", paper_id="CS301")
    log.emit(event_type="RELEASE_REQUEST", actor_id="ayu", result="SUCCESS", paper_id="CS301")
    pub = audit_key.public_key()

    for e in log.events:
        print(f"seq {e['seq']}: {e['event_type']:<16} {e['actor_id']:<7} prev={e['prev_hash'][:10]}  "
              f"hash={e['event_hash'][:10]}")
    print("\nUntouched log            :", verify_chain(log.events, pub))

    edited = copy.deepcopy(log.events)
    edited[1]["result"] = "SUCCESS"                       # hide Rohan's failed attempt
    print("Event 2 edited           :", verify_chain(edited, pub))

    deleted = copy.deepcopy(log.events)
    del deleted[1]                                        # delete Rohan's line completely
    print("Event 2 deleted          :", verify_chain(deleted, pub))

    # Rohan edits event 2 AND recomputes all hashes, but cannot sign with the audit key.
    forged = copy.deepcopy(log.events)
    forged[1]["result"] = "SUCCESS"
    prev = forged[0]["event_hash"]
    for e in forged[1:]:
        e["prev_hash"] = prev
        e["event_hash"] = body_hash({k: v for k, v in e.items() if k not in ("event_hash", "signature")})
        prev = e["event_hash"]
    print("Edited + hashes rebuilt  :", verify_chain(forged, pub))


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# GOAL
#   Every action in ExamVault (upload, status check, release request, login, admin
#   action) writes one audit event. Nobody - not even an administrator with full server
#   access - should be able to secretly edit, delete or reorder an event.
#
# TECHNIQUE 1: HASH CHAIN (like a mini blockchain on one server)
#   Each event stores:
#     seq        - 1, 2, 3, ... (no gaps allowed)
#     prev_hash  - the event_hash of the previous event (the first one uses 64 zeros)
#     event_hash - SHA3-256 of this event's canonical JSON (including prev_hash)
#   Because each hash includes the previous hash, changing event 2 changes its hash, so
#   event 3's prev_hash no longer matches, and so on to the end. Deleting an event leaves
#   a gap in seq and a broken link.
#
# TECHNIQUE 2: SIGNATURE ON EVERY EVENT
#   A clever attacker could edit event 2 and RECOMPUTE all later hashes (the demo shows
#   this). To stop that, each event_hash is signed with a dedicated ML-DSA-65 AUDIT key
#   (separate from the paper-signing key) under the context "exam-crypto-cloud/audit-event/v1".
#   Without the audit private key, rebuilt events have invalid signatures.
#
# TECHNIQUE 3: ANCHOR ON THE BLOCKCHAIN (Harsh's AuditAnchor contract)
#   If someone had the audit key too, they could rebuild the whole log. So batches of
#   events are summarised into one Merkle root and stored on the chain with anchorBatch
#   (see extra/blockchain/01_merkle_tree.py). The chain cannot be edited, so the server's
#   copy can always be checked against it.
#
# PRIVACY: WHITELISTED FIELDS
#   Events are built only from a fixed list of allowed fields (event type, time, actor,
#   result, reason code, paper ID, fingerprints ...). Passwords, tokens, keys and the PDF
#   can therefore never end up in the log, even by mistake.
#
# WHO USES THE LOG
#   - Ansh's AI reads events to detect attacks (failed logins, early release probing ...).
#   - Nayan's dashboard shows them on the Audit page.
#   - Harsh's AuditAnchor stores batch roots.
#   - CLI: `python -m examcrypto verify-events` runs this exact verification.
#
# EXAMPLE STORY
#   Rohan tried to open CS301 at 09:40 (event 2, DENIED). Later he gets server access and
#   deletes that line to hide it. verify-events immediately reports "missing or
#   reordered event" at seq 2. If he edits instead of deleting, it reports "hash
#   mismatch"; if he rebuilds the hashes, "bad signature".
# =====================================================================================
