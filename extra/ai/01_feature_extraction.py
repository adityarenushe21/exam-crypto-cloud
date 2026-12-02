# Turning audit log events into numbers (18 features) that the AI can use
# Real code in the project: ansh/threatdetect/features.py
# Run: python extra/ai/01_feature_extraction.py

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
TEN_MIN, ONE_HOUR = timedelta(minutes=10), timedelta(hours=1)
LOGIN_FAILS = {"AUTH_REQUIRED", "LOGIN_FAILED", "MFA_REQUIRED", "ACCOUNT_LOCKED"}
TOO_EARLY = {"RELEASE_TIME_NOT_REACHED", "CHAIN_NOT_RELEASED"}
TAMPERING = {"SIGNATURE_INVALID", "CIPHERTEXT_DIGEST_MISMATCH", "DECRYPTION_AUTHENTICATION_FAILED"}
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
# The AI cannot read log lines, so every event is turned into 18 numbers that
# describe what that person has been doing recently.
#
# Each person has their own history of the last hour. For every new event we count:
# - in the last 10 minutes: how many requests, how many denied, how many failed,
#   how many failed logins
# - in the last 1 hour: how many "too early" release tries, tampering errors,
#   role errors, blocked-paper tries, release requests, and different papers
# - about time: the hour (IST), is it night (before 8 am or after 8 pm),
#   is it a weekend, seconds since their last request
# - about this event: is it a release, an upload, denied, failed
#
# Only events seen so far are used (never future ones), so the same code works
# for training and for live monitoring.
#
# The counts come from reason codes written by the other modules
# (RELEASE_TIME_NOT_REACHED, LOGIN_FAILED, ROLE_NOT_ALLOWED ...), so the AI is
# counting real facts, not guessing. No passwords or paper content are used.
#
# These 18 numbers go to the rules (02), the Isolation Forest (03) and the
# Random Forest (04).
