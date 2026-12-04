# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Saving HIGH alerts on the blockchain without putting anyone's name there
# Real code in the project: ai_detection/threatdetect/chainflag.py (+ AuditAnchor.flagRisk by Harsh)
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
# Goal
# - Save HIGH alerts on the blockchain so nobody can delete them.
# - But never put a name there (false alarms would shame people).
#
# What is saved
# - subject_hash = HMAC-SHA3(secret salt, "role:username")
# - score (0-100)
# - reason_hash = hash of the alert details
# - hash of the log line that caused it
#
# Why the salt
# - Without salt: anyone can hash every staff name and match it.
# - With a secret 32-byte salt (kept on our server): outsiders cannot.
# - University (has the salt) can still check a name in an investigation.
#
# Tamper check
# - Full alert stays private.
# - If someone edits it, its hash no longer matches the chain.
#
# If blockchain is down
# - Alert still saved locally. Flag marked failed. Nothing crashes.

# Algorithm (formal)
# ------------------
# Algorithm 6: private on-chain risk flag
# Input : HIGH alert A, secret salt K (32 bytes)
# 1. subject = HMAC-SHA3-256(K, role + ":" + user)
# 2. reason  = SHA3-256(canonical JSON of score, reasons, top features, model version)
# 3. send flagRisk(subject, score, reason, event hash) to AuditAnchor via the gateway
# 4. if the gateway is down: keep the alert, mark the flag as failed
#
# Security property
# - Without K, guessing a name needs guessing a 256-bit secret.
# - With K, the university can confirm a name during an investigation.
