# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 3: EARLY_RELEASE_PROBING  (75 points -> HIGH)
# Fires when: 4 or more release tries before the paper was allowed to open, in the last 1 hour
# Real code: ai_detection/threatdetect/rules.py, features.py (early_release_1h)
# Run: python extra/ai/rules/rule_3_early_release_probing.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "EARLY_RELEASE_PROBING", 75, 4, 60
EARLY_CODES = {"RELEASE_TIME_NOT_REACHED", "CHAIN_NOT_RELEASED"}


def check(seen, e):
    count = sum(x["reason"] in EARLY_CODES for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: Ayu clicks Release one minute early by mistake, then on time", [
        event(29, "ayu", "RELEASE_REQUEST", "DENIED", "RELEASE_TIME_NOT_REACHED", "CS301"),
        event(31, "ayu", "RELEASE_REQUEST", "SUCCESS", paper="CS301"),
    ], check)
    replay("Attack: Rohan keeps trying to open CS301 before 10:00", [
        event(m, "rohan", "RELEASE_REQUEST", "DENIED", "RELEASE_TIME_NOT_REACHED", "CS301") for m in (2, 3, 5, 6, 8)
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone trying again and again to open a paper before exam time.
# - This is the main exam-leak attack.
#
# Which errors count (from Aditya's release checks)
# - RELEASE_TIME_NOT_REACHED: before the signed exam time
# - CHAIN_NOT_RELEASED: custodians have not approved yet
#
# How it counts
# - Same person, last 1 hour (longer window, because someone may try slowly).
#
# Threshold and points
# - 4 or more -> fires.
# - 75 points -> HIGH.
#
# Why 4
# - An officer may click early once or twice by mistake.
# - 4+ tries in an hour is deliberate probing.
#
# What it does NOT fire on
# - One early click followed by an on-time release.
#
# When it fires
# - HIGH alert. Usually also REPEATED_DENIALS (rule 8), so score = 75 + 5 = 80.
# - The paper was never at risk: the time lock and blockchain refused every try.

# Algorithm (formal)
# ------------------
# Algorithm: rule EARLY_RELEASE_PROBING
# Input : new event e at time t, audit log so far
# Output: (EARLY_RELEASE_PROBING, 75) or nothing
# 1. W <- events of e's person with time in (t - 60 min, t]
# 2. c <- number of events in W with too-early code (RELEASE_TIME_NOT_REACHED, CHAIN_NOT_RELEASED)
# 3. if c >= 4: return (EARLY_RELEASE_PROBING, 75)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
