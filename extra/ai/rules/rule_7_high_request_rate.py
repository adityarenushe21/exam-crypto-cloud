# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 7: HIGH_REQUEST_RATE  (45 points -> MEDIUM)
# Fires when: 15 or more requests (any kind) in the last 10 minutes
# Real code: ai_detection/threatdetect/rules.py, features.py (events_10m)
# Run: python extra/ai/rules/rule_7_high_request_rate.py

from rule_helpers import event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "HIGH_REQUEST_RATE", 45, 15, 10


def check(seen, e):
    count = len(recent(seen, e["who"], e["time"], WINDOW_MIN))
    return count, count >= THRESHOLD


def main():
    replay("Normal: Ayu checks status every few minutes", [
        event(m, "ayu", "STATUS_CHECK", paper="CS301") for m in (0, 3, 6, 9)
    ], check)
    print("Attack: a script makes 16 requests in about 4 minutes (showing the last few)")
    seen = [event(m * 0.25, "rohan", "STATUS_CHECK", paper="CS301") for m in range(16)]
    for i in range(12, 16):
        count, fired = check(seen[: i + 1], seen[i])
        print(f"  request {i + 1:>2}: count={count:<3} {'FIRES' if fired else '-'}")
    print()


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Too many requests too fast: usually a script or bot, not a person.
#
# How it counts
# - Every request by the same person in the last 10 minutes (success or not).
#
# Threshold and points
# - 15 or more -> fires.
# - 45 points -> MEDIUM (review).
#
# Why 15
# - A person clicking normally makes a few requests in 10 minutes.
# - 15+ is more than 1 every 40 seconds non-stop.
#
# Why only MEDIUM
# - Fast is not always bad (someone refreshing during an exam).
# - So it asks for a review, and gets stronger if other rules also fire (+5 each).
#
# What it does NOT fire on
# - Normal checking every few minutes.

# Algorithm (formal)
# ------------------
# Algorithm: rule HIGH_REQUEST_RATE
# Input : new event e at time t, audit log so far
# Output: (HIGH_REQUEST_RATE, 45) or nothing
# 1. W <- events of e's person with time in (t - 10 min, t]
# 2. c <- number of events in W with any request
# 3. if c >= 15: return (HIGH_REQUEST_RATE, 45)
# 4. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
