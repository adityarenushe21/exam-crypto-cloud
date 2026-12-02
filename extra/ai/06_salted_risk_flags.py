# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: privacy-preserving on-chain risk flags (salted HMAC-SHA3-256)
# Part of: AI-based threat detection (Ansh Sahni) + AuditAnchor.flagRisk (Harsh Kapile)
# Real project code: ansh/threatdetect/chainflag.py
#
# Run:  python extra/ai/06_salted_risk_flags.py   (standard library only)

import hashlib
import hmac
import json
import secrets


def subject_hash(salt: bytes, role: str, actor_id: str) -> str:
    return "0x" + hmac.new(salt, f"{role}:{actor_id}".encode(), hashlib.sha3_256).hexdigest()


def reason_hash(alert: dict) -> str:
    body = {k: alert.get(k) for k in ("risk_score", "reason_codes", "top_features", "model_version")}
    return "0x" + hashlib.sha3_256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    salt = secrets.token_bytes(32)          # stays on our server only (file permission 600)
    alert = {"actor_role": "release_officer", "actor_id": "rohan", "risk_score": 80,
             "reason_codes": ["EARLY_RELEASE_PROBING", "REPEATED_DENIALS"],
             "top_features": [{"feature": "early_release_1h", "value": 5.0}], "model_version": "1.0",
             "event_hash": "116cb04026" + "0" * 54}

    payload = {"subject_hash": subject_hash(salt, "release_officer", "rohan"),
               "score": alert["risk_score"], "reason_hash": reason_hash(alert),
               "event_hash": "0x" + alert["event_hash"]}
    print("Sent to AuditAnchor.flagRisk (public on the chain):")
    for k, v in payload.items():
        print(f"  {k:<13}: {v}")

    # Anyone on the chain tries to guess who it was by hashing likely names WITHOUT the salt.
    guess = "0x" + hashlib.sha3_256(b"release_officer:rohan").hexdigest()
    print("\nOutsider guesses 'rohan' without salt :", guess == payload["subject_hash"])
    # The university, which holds the salt, can confirm a suspect.
    print("University checks 'rohan' with salt   :", subject_hash(salt, "release_officer", "rohan")
          == payload["subject_hash"])
    print("Same person, another deployment's salt:",
          subject_hash(secrets.token_bytes(32), "release_officer", "rohan") == payload["subject_hash"])

    edited = dict(alert, risk_score=20)
    print("Alert details edited later            :", reason_hash(edited) == payload["reason_hash"],
          "-> mismatch shows tampering")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# GOAL
#   When the AI raises a HIGH alert, record it on the blockchain so nobody can quietly
#   delete it later (for example an insider covering for a friend). But the blockchain is
#   readable by everyone, and putting "Rohan, release officer, suspected attacker" there
#   forever would be a privacy problem, especially if the alert was a false alarm.
#
# WHAT IS STORED ON-CHAIN (AuditAnchor.flagRisk)
#   subject_hash = HMAC-SHA3-256(secret salt, "role:actor_id")
#   score        = 0-100 risk score
#   reason_hash  = SHA3-256 of the alert's canonical JSON (score, reasons, top features,
#                  model version)
#   event_hash   = the audit event that triggered it (already covered by a Merkle root
#                  anchored with anchorBatch, so the flag points to a provable log entry)
#   No names, no reasons in plain text.
#
# WHY A SALTED HMAC AND NOT A PLAIN HASH
#   A plain SHA3("release_officer:rohan") could be reversed by a DICTIONARY attack: an
#   outsider hashes every staff name and compares. With HMAC and a 32-byte secret salt that
#   never leaves the university's server, the outsider would need to guess the salt
#   (2^256 possibilities). The university, holding the salt, can still confirm whether a
#   given flag belongs to a given account during an investigation.
#   (HMAC is explained in extra/crypto/02_hkdf_sha256.py.)
#
# WHAT THE REASON HASH GIVES
#   The full alert stays in the private alert store. Its hash is on the chain. If someone
#   edits the alert later (e.g. lowers the score from 80 to 20), its hash no longer matches
#   the on-chain value.
#
# WHO CAN FLAG
#   Only HIGH alerts (new or escalated) are flagged, through the chain gateway (port 8546).
#   Started with --flag-on-chain (start.sh does this in --real-chain mode). If the chain is
#   down, the alert is still saved locally and the flag result is FAILED; nothing crashes.
#
# EXAMPLE STORY
#   Rohan's early-release probing becomes a HIGH alert. A flag with a meaningless-looking
#   subject hash goes on the chain. Weeks later someone deletes the alert from the server:
#   the on-chain flag (and its event hash in an anchored batch) proves an alert existed,
#   and the university can show, using its salt, which account it was about.
# =====================================================================================
