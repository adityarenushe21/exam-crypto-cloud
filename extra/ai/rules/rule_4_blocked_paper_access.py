# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 4: BLOCKED_PAPER_ACCESS  (70 points -> HIGH)
# Fires when: 2 or more tries on a frozen paper, or by a restricted account, in the last 1 hour
# Real code: ai_detection/threatdetect/rules.py, features.py (blocked_paper_1h)
# Run: python extra/ai/rules/rule_4_blocked_paper_access.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "BLOCKED_PAPER_ACCESS", 70, 2, 60
BLOCKED_CODES = {"CHAIN_PAPER_BLOCKED", "ACCOUNT_RESTRICTED"}


def check(seen, e):
    count = sum(x["reason"] in BLOCKED_CODES for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: Ayu tries once, sees the paper is frozen, and stops", [
        event(31, "ayu", "RELEASE_REQUEST", "DENIED", "CHAIN_PAPER_BLOCKED", "CS301"),
    ], check)
    replay("Attack: custodians froze CS301 after a leak rumour; Rohan keeps trying", [
        event(31, "rohan", "RELEASE_REQUEST", "DENIED", "CHAIN_PAPER_BLOCKED", "CS301"),
        event(33, "rohan", "RELEASE_REQUEST", "DENIED", "CHAIN_PAPER_BLOCKED", "CS301"),
        event(36, "rohan", "STATUS_CHECK", "DENIED", "ACCOUNT_RESTRICTED", "CS301"),
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone pushing against a block that was put there on purpose.
#
# Which errors count
# - CHAIN_PAPER_BLOCKED: paper is frozen / revoked / compromised on the blockchain
# - ACCOUNT_RESTRICTED: an admin has restricted this account
#
# How it counts
# - Same person, last 1 hour.
#
# Threshold and points
# - 2 or more -> fires.
# - 70 points -> HIGH.
#
# Why 2
# - The first try can be innocent (they did not know about the freeze).
# - Trying again after being told "blocked" is suspicious.
#
# What it does NOT fire on
# - One try that is refused, then nothing more.
#
# When it fires
# - HIGH alert. A frozen paper is a sensitive moment, so the admin should look quickly.

# Algorithm (formal)
# ------------------
# Algorithm: rule BLOCKED_PAPER_ACCESS
# Input : new event e at time t, audit log so far
# Output: (BLOCKED_PAPER_ACCESS, 70) or nothing
# 1. W <- events of e's person with time in (t - 60 min, t]
# 2. c <- number of events in W with blocked code (CHAIN_PAPER_BLOCKED, ACCOUNT_RESTRICTED)
# 3. if c >= 2: return (BLOCKED_PAPER_ACCESS, 70)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
