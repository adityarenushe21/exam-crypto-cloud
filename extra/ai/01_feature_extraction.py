# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Turning audit log events into numbers (18 features) that the AI can use
# Real code in the project: ai_detection/threatdetect/features.py
# Run: python extra/ai/01_feature_extraction.py

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
TEN_MIN, ONE_HOUR = timedelta(minutes=10), timedelta(hours=1)
LOGIN_FAILS = {"AUTH_REQUIRED", "LOGIN_FAILED", "MFA_REQUIRED", "ACCOUNT_LOCKED"}
TOO_EARLY = {"RELEASE_TIME_NOT_REACHED", "CHAIN_NOT_RELEASED"}
TAMPERING = {"SIGNATURE_INVALID", "UNTRUSTED_SIGNER", "CIPHERTEXT_DIGEST_MISMATCH",
             "DECRYPTION_AUTHENTICATION_FAILED", "CHAIN_RECORD_MISMATCH", "MANIFEST_MALFORMED",
             "WRONG_RECIPIENT_KEY"}
BLOCKED = {"CHAIN_PAPER_BLOCKED", "ACCOUNT_RESTRICTED"}

FEATURES = ["hour_local", "off_hours", "weekend", "events_10m", "denied_10m", "failed_10m",
            "auth_fail_10m", "early_release_1h", "integrity_fail_1h", "role_denied_1h",
            "blocked_paper_1h", "release_req_1h", "distinct_papers_1h", "secs_since_prev",
            "is_release_request", "is_upload", "is_denied", "is_failed"]


class FeatureExtractor:
    def __init__(self):
        self.history = defaultdict(deque)       # each person has their own history

    def update(self, e):
        t = e["time"]
        h = self.history[e["actor"]]
        prev = h[-1][0] if h else None
        h.append((t, e))
        while t - h[0][0] > ONE_HOUR:           # forget events older than 1 hour
            h.popleft()
        last10 = [x for tt, x in h if t - tt <= TEN_MIN]
        last60 = [x for _, x in h]
        hour = t.astimezone(IST).hour
        f = {
            "hour_local": hour,
            "off_hours": int(hour < 8 or hour >= 20),
            "weekend": int(t.astimezone(IST).weekday() >= 5),
            "events_10m": len(last10),
            "denied_10m": sum(x["result"] == "DENIED" for x in last10),
            "failed_10m": sum(x["result"] == "FAILED" for x in last10),
            "auth_fail_10m": sum(x.get("reason") in LOGIN_FAILS for x in last10),
            "early_release_1h": sum(x.get("reason") in TOO_EARLY for x in last60),
            "integrity_fail_1h": sum(x.get("reason") in TAMPERING for x in last60),
            "role_denied_1h": sum(x.get("reason") == "ROLE_NOT_ALLOWED" for x in last60),
            "blocked_paper_1h": sum(x.get("reason") in BLOCKED for x in last60),
            "release_req_1h": sum(x["type"] == "RELEASE_REQUEST" for x in last60),
            "distinct_papers_1h": len({x.get("paper") for x in last60 if x.get("paper")}),
            "secs_since_prev": min(3600.0, (t - prev).total_seconds()) if prev else 3600.0,
            "is_release_request": int(e["type"] == "RELEASE_REQUEST"),
            "is_upload": int(e["type"] == "UPLOAD"),
            "is_denied": int(e["result"] == "DENIED"),
            "is_failed": int(e["result"] == "FAILED"),
        }
        return [float(f[name]) for name in FEATURES]


def main():
    t0 = datetime(2026, 12, 10, 3, 30, tzinfo=timezone.utc)          # 09:00 IST
    fx = FeatureExtractor()
    events = [dict(time=t0, actor="ayu", type="STATUS_CHECK", result="SUCCESS", paper="CS301")]
    for i in range(5):                                                # Rohan clicks Release 5 times
        events.append(dict(time=t0 + timedelta(minutes=2 + i), actor="rohan", type="RELEASE_REQUEST",
                           result="DENIED", reason="RELEASE_TIME_NOT_REACHED", paper="CS301"))
    show = ["events_10m", "denied_10m", "early_release_1h", "secs_since_prev"]
    print(f"{'who':<6}", *[f"{s:>17}" for s in show])
    for e in events:
        v = dict(zip(FEATURES, fx.update(e)))
        print(f"{e['actor']:<6}", *[f"{v[s]:>17.0f}" for s in show])
    print("\nRohan's 5th click has early_release_1h = 5, so the early release rule (4 or more) fires.")


if __name__ == "__main__":
    main()


# How it works
# ------------
# Why
# - AI cannot read log lines. Each event becomes 18 numbers.
#
# Per person, we count
# - Last 10 min: requests, denied, failed, failed logins.
# - Last 1 hour: too-early tries, tampering errors, role errors,
#   blocked-paper tries, release requests, different papers.
# - Time: hour, night (before 8 am / after 8 pm), weekend, seconds since last request.
# - This event: release? upload? denied? failed?
#
# Rules
# - Only past events used (never future ones).
# - Same code for training and live use.
# - Counts come from reason codes written by other modules.
# - No passwords or paper content.
#
# What the demo shows
# - Rohan clicks Release 5 times -> early_release_1h goes 1 to 5.
# - Ayu's numbers are separate.
#
# Next
# - These numbers go to rules (02), Isolation Forest (03), Random Forest (04).

# Algorithm (formal)
# ------------------
# Algorithm 1: streaming feature extraction
# Input : event e at time t, per-person histories H
# Output: feature vector x (18 numbers)
# 1. a <- person of e
# 2. add e to H[a]; drop events older than t - 60 min
# 3. S <- events of a in the last 10 min;  L <- events of a in the last 60 min
# 4. time      : hour (IST), night (hour < 8 or >= 20), weekend
# 5. volume    : |S|, release requests in L, distinct papers in L
# 6. failures  : denied in S, failed in S, login failures in S,
#                too-early in L, tampering in L, role errors in L, blocked in L,
#                seconds since previous event (max 3600)
# 7. this event: is release, is upload, is denied, is failed
# 8. return x
#
# Time sequence (one event)
# - t + 0 s   : event written to the signed audit log
# - t + <=2 s : watcher reads it -> this algorithm runs -> x goes to Algorithms 2, 3, 4
#
# Cost
# - O(events of that person in the last hour) per event.
#
# Full description of all 6 AI algorithms: extra/ai/ALGORITHM.md
