# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 8: REPEATED_DENIALS  (40 points -> MEDIUM)
# Fires when: 3 or more denied requests (any reason) in the last 10 minutes
# Real code: ai_detection/threatdetect/rules.py, features.py (denied_10m)
# Run: python extra/ai/rules/rule_8_repeated_denials.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "REPEATED_DENIALS", 40, 3, 10


def check(seen, e):
    count = sum(x["result"] == "DENIED" for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: one denial, then normal work", [
        event(0, "ayu", "RELEASE_REQUEST", "DENIED", "RELEASE_TIME_NOT_REACHED", "CS301"),
        event(4, "ayu", "STATUS_CHECK", paper="CS301"),
    ], check)
    replay("Attack: Rohan gets refused again and again for different reasons", [
        event(0, "rohan", "RELEASE_REQUEST", "DENIED", "RELEASE_TIME_NOT_REACHED", "CS301"),
        event(2, "rohan", "READ_EVENTS", "DENIED", "ROLE_NOT_ALLOWED"),
        event(4, "rohan", "RELEASE_REQUEST", "DENIED", "CHAIN_NOT_RELEASED", "CS301"),
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone who keeps getting "no", for any reason.
# - An early warning, before a stronger rule is reached.
#
# How it counts
# - Same person, last 10 minutes, result = DENIED (any reason code).
#
# Threshold and points
# - 3 or more -> fires.
# - 40 points -> MEDIUM (lowest alert level).
#
# Why 3
# - 1-2 refusals happen in normal use.
# - 3 in 10 minutes is worth a look.
#
# How it works with other rules
# - Often fires together with rule 3 or rule 5.
# - Score = strongest rule + 5 per extra rule.
# - Example: EARLY_RELEASE_PROBING (75) + REPEATED_DENIALS -> 80, HIGH.
#
# What it does NOT fire on
# - One refused click followed by normal work.

# Algorithm (formal)
# ------------------
# Algorithm: rule REPEATED_DENIALS
# Input : new event e at time t, audit log so far
# Output: (REPEATED_DENIALS, 40) or nothing
# 1. W <- events of e's person with time in (t - 10 min, t]
# 2. c <- number of events in W with result = DENIED
# 3. if c >= 3: return (REPEATED_DENIALS, 40)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
