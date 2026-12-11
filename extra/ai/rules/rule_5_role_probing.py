# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 5: ROLE_PROBING  (70 points -> HIGH)
# Fires when: 3 or more actions outside the person's role in the last 1 hour
# Real code: ai_detection/threatdetect/rules.py, features.py (role_denied_1h)
# Run: python extra/ai/rules/rule_5_role_probing.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "ROLE_PROBING", 70, 3, 60


def check(seen, e):
    count = sum(x["reason"] == "ROLE_NOT_ALLOWED" for x in recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: a new auditor clicks a button they cannot use, once", [
        event(5, "meera", "SEAL", "DENIED", "ROLE_NOT_ALLOWED"),
        event(6, "meera", "READ_EVENTS", "SUCCESS"),
    ], check)
    replay("Attack: Rohan (exam authority) tries actions that are not his job", [
        event(10, "rohan", "RELEASE_REQUEST", "DENIED", "ROLE_NOT_ALLOWED", "CS301"),
        event(12, "rohan", "READ_EVENTS", "DENIED", "ROLE_NOT_ALLOWED"),
        event(15, "rohan", "ANCHOR_EVENTS", "DENIED", "ROLE_NOT_ALLOWED"),
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone testing what they can get away with, using their own account.
# - Or a stolen account being explored by an attacker.
#
# Which error counts (from the role check)
# - ROLE_NOT_ALLOWED: e.g. an uploader clicks Release, an officer reads admin logs.
#
# How it counts
# - Same person, last 1 hour.
#
# Threshold and points
# - 3 or more -> fires.
# - 70 points -> HIGH.
#
# Why 3
# - One wrong click is normal (new user, wrong button).
# - 3 different forbidden actions in an hour is exploring on purpose.
#
# What it does NOT fire on
# - One wrong click, then normal work.
#
# When it fires
# - HIGH alert. The roles already blocked every action; the alert tells the admin who tried.

# Algorithm (formal)
# ------------------
# Algorithm: rule ROLE_PROBING
# Input : new event e at time t, audit log so far
# Output: (ROLE_PROBING, 70) or nothing
# 1. W <- events of e's person with time in (t - 60 min, t]
# 2. c <- number of events in W with ROLE_NOT_ALLOWED
# 3. if c >= 3: return (ROLE_PROBING, 70)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
