# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 2: AUTH_FAILURE_BURST  (75 points -> HIGH)
# Fires when: 8 or more failed logins / requests without a valid login in the last 10 minutes
# Real code: ai_detection/threatdetect/rules.py, features.py (auth_fail_10m)
# Run: python extra/ai/rules/rule_2_auth_failure_burst.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "AUTH_FAILURE_BURST", 75, 8, 10
AUTH_CODES = {"AUTH_REQUIRED", "LOGIN_FAILED", "MFA_REQUIRED", "ACCOUNT_LOCKED"}


def check(seen, e):
    count = sum(x["reason"] in AUTH_CODES for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: Ayu mistypes her password twice, then logs in", [
        event(0, "ayu", "LOGIN", "DENIED", "LOGIN_FAILED"),
        event(1, "ayu", "LOGIN", "DENIED", "LOGIN_FAILED"),
        event(2, "ayu", "LOGIN", "SUCCESS"),
    ], check)
    replay("Attack: Rohan's script tries many passwords quickly", [
        event(m, "rohan", "LOGIN", "DENIED", "LOGIN_FAILED" if m < 5 else "ACCOUNT_LOCKED") for m in range(9)
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Password guessing (brute force) or a script hitting the API without logging in.
#
# Which errors count (from the controlcenter login code)
# - LOGIN_FAILED: wrong password or wrong 6-digit code
# - ACCOUNT_LOCKED: tried while locked
# - MFA_REQUIRED: tried to skip the 6-digit code
# - AUTH_REQUIRED: request with no valid session
#
# How it counts
# - Same person, last 10 minutes.
#
# Threshold and points
# - 8 or more -> fires.
# - 75 points -> HIGH.
#
# Why 8
# - People mistype 1-3 times. 8 in 10 minutes is a script, not a person.
# - The account locks after 5 wrong passwords, so 8+ means they kept going while locked.
#
# What it does NOT fire on
# - A few typos followed by a good login.
#
# When it fires
# - HIGH alert. Admin can restrict the account.
# - Works together with the automatic lockout (5 failures -> 15 min lock).

# Algorithm (formal)
# ------------------
# Algorithm: rule AUTH_FAILURE_BURST
# Input : new event e at time t, audit log so far
# Output: (AUTH_FAILURE_BURST, 75) or nothing
# 1. W <- events of e's person with time in (t - 10 min, t]
# 2. c <- number of events in W with login failure code (4 codes, see AUTH_CODES)
# 3. if c >= 8: return (AUTH_FAILURE_BURST, 75)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
