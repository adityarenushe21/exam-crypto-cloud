# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: streaming behavioural feature extraction (18 features per event)
# Part of: AI-based threat detection (Ansh Sahni)
# Real project code: ansh/threatdetect/features.py
#
# Run:  python extra/ai/01_feature_extraction.py   (standard library only)

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
WIN_SHORT, WIN_LONG = timedelta(minutes=10), timedelta(hours=1)
AUTH_FAIL = {"AUTH_REQUIRED", "LOGIN_FAILED", "MFA_REQUIRED", "ACCOUNT_LOCKED"}
EARLY = {"RELEASE_TIME_NOT_REACHED", "CHAIN_NOT_RELEASED"}
INTEGRITY = {"SIGNATURE_INVALID", "CIPHERTEXT_DIGEST_MISMATCH", "DECRYPTION_AUTHENTICATION_FAILED"}
BLOCKED = {"CHAIN_PAPER_BLOCKED", "ACCOUNT_RESTRICTED"}

FEATURES = ["hour_local", "off_hours", "weekend", "events_10m", "denied_10m", "failed_10m",
            "auth_fail_10m", "early_release_1h", "integrity_fail_1h", "role_denied_1h",
            "blocked_paper_1h", "release_req_1h", "distinct_papers_1h", "secs_since_prev",
            "is_release_request", "is_upload", "is_denied", "is_failed"]


class FeatureExtractor:
    def __init__(self):
        self.history = defaultdict(deque)          # actor -> recent (time, event) pairs

    def update(self, e):
        ts = e["time"]
        h = self.history[f"{e['role']}:{e['actor']}"]
        prev = h[-1][0] if h else None
        h.append((ts, e))
        while h and ts - h[0][0] > WIN_LONG:       # forget anything older than 1 hour
            h.popleft()
        short = [x for t, x in h if ts - t <= WIN_SHORT]
        long = [x for _, x in h]
        code = lambda x: x.get("reason")
        local = ts.astimezone(IST)
        f = {
            "hour_local": local.hour,
            "off_hours": int(local.hour < 8 or local.hour >= 20),
            "weekend": int(local.weekday() >= 5),
            "events_10m": len(short),
            "denied_10m": sum(x["result"] == "DENIED" for x in short),
            "failed_10m": sum(x["result"] == "FAILED" for x in short),
            "auth_fail_10m": sum(code(x) in AUTH_FAIL for x in short),
            "early_release_1h": sum(code(x) in EARLY for x in long),
            "integrity_fail_1h": sum(code(x) in INTEGRITY for x in long),
            "role_denied_1h": sum(code(x) == "ROLE_NOT_ALLOWED" for x in long),
            "blocked_paper_1h": sum(code(x) in BLOCKED for x in long),
            "release_req_1h": sum(x["type"] == "RELEASE_REQUEST" for x in long),
            "distinct_papers_1h": len({x.get("paper") for x in long if x.get("paper")}),
            "secs_since_prev": min(3600.0, (ts - prev).total_seconds()) if prev else 3600.0,
            "is_release_request": int(e["type"] == "RELEASE_REQUEST"),
            "is_upload": int(e["type"] == "UPLOAD"),
            "is_denied": int(e["result"] == "DENIED"),
            "is_failed": int(e["result"] == "FAILED"),
        }
        return [float(f[n]) for n in FEATURES]


def main():
    t0 = datetime(2026, 12, 10, 3, 30, tzinfo=timezone.utc)        # 09:00 IST
    fx = FeatureExtractor()
    events = [dict(time=t0, actor="ayu", role="release_officer", type="STATUS_CHECK", result="SUCCESS",
                   paper="CS301")]
    for i in range(5):                                             # Rohan probing early release
        events.append(dict(time=t0 + timedelta(minutes=2 + i), actor="rohan", role="release_officer",
                           type="RELEASE_REQUEST", result="DENIED", reason="RELEASE_TIME_NOT_REACHED",
                           paper="CS301"))
    show = ["events_10m", "denied_10m", "early_release_1h", "release_req_1h", "secs_since_prev", "hour_local"]
    print(f"{'actor':<6}", *[f"{s:>17}" for s in show])
    for e in events:
        v = dict(zip(FEATURES, fx.update(e)))
        print(f"{e['actor']:<6}", *[f"{v[s]:>17.0f}" for s in show])
    print("\nRohan's 5th event has early_release_1h = 5 -> the EARLY_RELEASE_PROBING rule (>= 4) fires.")
    print("Ayu's history is separate: her counters are not affected by Rohan.")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHY FEATURES?
#   Machine-learning models and rules cannot read raw log lines. Each audit event is turned
#   into a list of 18 NUMBERS that describe the behaviour of that user around that moment:
#   "how many requests in the last 10 minutes, how many were denied, is it night ...".
#
# STREAMING, NO LOOK-AHEAD
#   update(event) uses only events seen SO FAR. The same code works offline (training on a
#   log file) and live (the watcher reads new events every 2 seconds). Using future events
#   during training would make results look better than real life ("data leakage").
#
# PER-ACTOR SLIDING WINDOWS
#   History is kept per "role:actor_id". Each actor has a queue of their events from the
#   last hour; older events are dropped (popleft). Counters use two windows:
#     10 minutes - fast bursts: events_10m, denied_10m, failed_10m, auth_fail_10m
#     1 hour     - slower probing: early_release_1h, integrity_fail_1h, role_denied_1h,
#                  blocked_paper_1h, release_req_1h, distinct_papers_1h
#
# THE 18 FEATURES IN 4 GROUPS
#   TIME (3):      hour_local (IST), off_hours (before 08:00 or from 20:00), weekend
#   VOLUME (3):    events_10m, release_req_1h, distinct_papers_1h
#   FAILURES (8):  denied_10m, failed_10m, auth_fail_10m, early_release_1h,
#                  integrity_fail_1h, role_denied_1h, blocked_paper_1h, secs_since_prev
#                  (secs_since_prev: very small = machine-speed requests; capped at 3600)
#   THIS EVENT (4): is_release_request, is_upload, is_denied, is_failed
#
# WHERE THE REASON CODES COME FROM
#   Aditya's pipeline and Nayan's login write a reason_code into every audit event
#   (RELEASE_TIME_NOT_REACHED, LOGIN_FAILED, ROLE_NOT_ALLOWED, CHAIN_PAPER_BLOCKED ...).
#   The feature extractor groups those codes into the counters above. So the AI does not
#   guess what happened; it counts facts recorded by the other modules.
#
# PRIVACY
#   Only behaviour metadata is used: event types, results, reason codes, times, paper IDs.
#   Never passwords, tokens or paper contents (the audit log never contains them).
#
# EXAMPLE STORY
#   Rohan clicks Release on CS301 five times between 09:02 and 09:06. His early_release_1h
#   counter climbs 1, 2, 3, 4, 5 and denied_10m with it. Ayu's single status check has all
#   counters at 1 or 0. These numbers go to the rules (02), the Isolation Forest (03) and
#   the Random Forest (04).
# =====================================================================================
