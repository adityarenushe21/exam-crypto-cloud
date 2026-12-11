# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AI Rule 6: OFF_HOURS_BULK_ACCESS  (65 points -> MEDIUM)
# Fires when: it is night (before 08:00 or from 20:00 IST) AND 5 or more different papers in the last 1 hour
# Real code: ai_detection/threatdetect/rules.py, features.py (off_hours, distinct_papers_1h)
# Run: python extra/ai/rules/rule_6_off_hours_bulk_access.py

from datetime import datetime, timezone

from rule_helpers import IST, event, recent, replay

NAME, POINTS, THRESHOLD, WINDOW_MIN = "OFF_HOURS_BULK_ACCESS", 65, 5, 60
NIGHT_START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)     # 22:00 IST


def is_night(t):
    h = t.astimezone(IST).hour
    return h < 8 or h >= 20


def check(seen, e):
    papers = {x["paper"] for x in recent(seen, e["who"], e["time"], WINDOW_MIN) if x["paper"]}
    return len(papers), is_night(e["time"]) and len(papers) >= THRESHOLD


def main():
    replay("Normal: Ayu works late and checks one paper a few times", [
        event(m, "ayu", "STATUS_CHECK", paper="CS301", start=NIGHT_START) for m in (0, 10, 20)
    ], check)
    replay("Attack: at 10 pm Rohan goes through many different papers", [
        event(m, "rohan", "STATUS_CHECK", paper=p, start=NIGHT_START)
        for m, p in zip(range(0, 12, 2), ["CS301", "CS302", "CS303", "EE201", "ME110", "MA101"])
    ], check)


if __name__ == "__main__":
    main()


# Detailed explanation
# --------------------
# What it catches
# - Someone collecting information on many papers at night, when nobody is watching.
#
# How it counts
# - Is it night? (before 08:00 or from 20:00, India time)
# - How many DIFFERENT papers has this person touched in the last 1 hour?
#
# Threshold and points
# - Night AND 5 or more different papers -> fires.
# - 65 points -> MEDIUM (review), not HIGH.
#
# Why both conditions
# - Night alone is NOT suspicious: staff work late before exams.
# - Many papers in the day can be normal exam-cell work.
# - Both together is unusual.
#
# Why only MEDIUM
# - It is about behaviour, not a refused action. A human should check first.
#
# Fairness note
# - This is the ONLY rule that uses time of day.
# - We removed time from the Random Forest so it does not blame night workers.
#
# What it does NOT fire on
# - Ayu checking one paper at 10 pm. Count = 1, no alert.

# Algorithm (formal)
# ------------------
# Algorithm: rule OFF_HOURS_BULK_ACCESS
# Input : new event e at time t, audit log so far
# Output: (OFF_HOURS_BULK_ACCESS, 65) or nothing
# 1. W <- events of e's person with time in (t - 60 min, t]
# 2. c <- number of DIFFERENT papers in W
# 3. night <- hour of t (IST) < 8 or >= 20
# 4. if night and c >= 5: return (OFF_HOURS_BULK_ACCESS, 65)
# 5. else: return nothing
#
# Time sequence
# - event written to the signed log -> watcher reads it within 2 s
# - this rule runs on the updated window -> result goes to the rule score (02_rule_engine.py)
# - score >= 70 -> HIGH alert, 40-69 -> MEDIUM, combined with the other rules (+5 each)
#
# Cost
# - O(|W|) per event, where |W| = that person's events in the window.
