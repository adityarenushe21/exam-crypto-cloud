# Saving HIGH alerts on the blockchain without putting anyone's name there
# Real code in the project: ansh/threatdetect/chainflag.py (+ AuditAnchor.flagRisk by Harsh)
# Run: python extra/ai/06_salted_risk_flags.py

import hashlib
import hmac
import json
import secrets


def subject_hash(salt, role, user):
    return "0x" + hmac.new(salt, f"{role}:{user}".encode(), hashlib.sha3_256).hexdigest()


def reason_hash(alert):
    body = {k: alert[k] for k in ("risk_score", "reason_codes")}
    return "0x" + hashlib.sha3_256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def main():
    salt = secrets.token_bytes(32)          # stays on our server only
    alert = {"risk_score": 80, "reason_codes": ["EARLY_RELEASE_PROBING", "REPEATED_DENIALS"]}

    flag = {"subject_hash": subject_hash(salt, "release_officer", "rohan"),
            "score": 80, "reason_hash": reason_hash(alert)}
    print("Saved on the blockchain (anyone can read it):")
    for k, v in flag.items():
        print(f"  {k:<13}: {v}")

    guess = "0x" + hashlib.sha3_256(b"release_officer:rohan").hexdigest()
    print("\nOutsider guesses 'rohan' without salt :", guess == flag["subject_hash"])
    print("University checks 'rohan' with salt   :",
          subject_hash(salt, "release_officer", "rohan") == flag["subject_hash"])
    print("Alert changed later (score 80 -> 20)  :", reason_hash(dict(alert, risk_score=20)) == flag["reason_hash"])


if __name__ == "__main__":
    main()


# How it works
# ------------
# When there is a HIGH alert, we save a record of it on the blockchain, so nobody
# can quietly delete it later. But everyone can read the blockchain, and writing
# "Rohan is a suspect" there forever would be unfair, especially if it was a
# false alarm.
#
# So we only save:
# - subject_hash: HMAC-SHA3 of "role:username" with a secret salt
# - score: 0 to 100
# - reason_hash: a hash of the alert details
# - the hash of the log line that caused it
# No names and no reasons in plain text.
#
# Why the salt? Without it, anyone could hash every staff name and see which one
# matches. The salt is secret (32 random bytes kept on our server), so outsiders
# cannot do that. The university, which has the salt, can still check a name if
# there is an investigation.
#
# The full alert stays in our private alert store. If someone edits it later,
# its hash will not match the one on the blockchain.
#
# If the blockchain is down, the alert is still saved locally and the flag is
# marked as failed. Nothing crashes.
