# AI Rule 1: INTEGRITY_FAILURE  (80 points -> HIGH)
# Fires when: 1 or more tampering errors in the last 1 hour
# Real code: ansh/threatdetect/rules.py (rule list), features.py (integrity_fail_1h)
# Run: python extra/ai/rules/rule_1_integrity_failure.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "INTEGRITY_FAILURE", 80, 1, 60
TAMPER_CODES = {"SIGNATURE_INVALID", "UNTRUSTED_SIGNER", "CIPHERTEXT_DIGEST_MISMATCH",
                "DECRYPTION_AUTHENTICATION_FAILED", "CHAIN_RECORD_MISMATCH",
                "MANIFEST_MALFORMED", "WRONG_RECIPIENT_KEY"}


def check(seen, e):
    count = sum(x["reason"] in TAMPER_CODES for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: Ayu checks and releases a good paper", [
        event(0, "ayu", "STATUS_CHECK", paper="CS301"),
        event(31, "ayu", "RELEASE_REQUEST", paper="CS301"),
    ], check)
    replay("Attack: Rohan swapped the file in S3, then someone tries to release it", [
        event(31, "ayu", "RELEASE_REQUEST", "FAILED", "CIPHERTEXT_DIGEST_MISMATCH", "CS301"),
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone changed a stored paper, its manifest, or its blockchain record.
#
# Which errors count (from Aditya's release checks)
# - SIGNATURE_INVALID: manifest was edited
# - UNTRUSTED_SIGNER: signed by an unknown key
# - CIPHERTEXT_DIGEST_MISMATCH: encrypted file was swapped
# - DECRYPTION_AUTHENTICATION_FAILED: AES-GCM tag failed
# - CHAIN_RECORD_MISMATCH: file does not match the blockchain record
# - MANIFEST_MALFORMED: manifest is broken
# - WRONG_RECIPIENT_KEY: wrong release key used
#
# How it counts
# - Looks at the same person's events in the last 1 hour.
# - Counts events with one of the codes above.
#
# Threshold and points
# - 1 or more -> fires.
# - 80 points -> HIGH straight away.
#
# Why only 1
# - Normal use never produces these errors.
# - Even one means someone touched the stored data.
#
# What it does NOT fire on
# - Normal uploads, checks and releases.
# - Too-early tries (that is rule 3).
#
# When it fires
# - HIGH alert, admin is asked to review and can restrict the account.
# - Alert is also saved on the blockchain (salted, no name).
# - The paper itself was already safe: the release check refused it.
