# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: transparent rule engine (8 rules, points + reason codes)
# Part of: AI-based threat detection (Ansh Sahni)
# Real project code: ansh/threatdetect/rules.py
#
# Run:  python extra/ai/02_rule_engine.py   (standard library only)

FEATURES = ["hour_local", "off_hours", "weekend", "events_10m", "denied_10m", "failed_10m",
            "auth_fail_10m", "early_release_1h", "integrity_fail_1h", "role_denied_1h",
            "blocked_paper_1h", "release_req_1h", "distinct_papers_1h", "secs_since_prev",
            "is_release_request", "is_upload", "is_denied", "is_failed"]
I = {n: i for i, n in enumerate(FEATURES)}

# (reason code, points, test)
RULES = [
    ("INTEGRITY_FAILURE", 80, lambda f: f[I["integrity_fail_1h"]] >= 1),
    ("AUTH_FAILURE_BURST", 75, lambda f: f[I["auth_fail_10m"]] >= 8),
    ("EARLY_RELEASE_PROBING", 75, lambda f: f[I["early_release_1h"]] >= 4),
    ("BLOCKED_PAPER_ACCESS", 70, lambda f: f[I["blocked_paper_1h"]] >= 2),
    ("ROLE_PROBING", 70, lambda f: f[I["role_denied_1h"]] >= 3),
    ("OFF_HOURS_BULK_ACCESS", 65, lambda f: f[I["off_hours"]] == 1 and f[I["distinct_papers_1h"]] >= 5),
    ("HIGH_REQUEST_RATE", 45, lambda f: f[I["events_10m"]] >= 15),
    ("REPEATED_DENIALS", 40, lambda f: f[I["denied_10m"]] >= 3),
]


def evaluate(f):
    hits = sorted([(c, p) for c, p, test in RULES if test(f)], key=lambda x: -x[1])
    if not hits:
        return 0, []
    return min(100, hits[0][1] + 5 * (len(hits) - 1)), [c for c, _ in hits]


def vec(**kw):
    v = [0.0] * len(FEATURES)
    v[I["hour_local"]], v[I["secs_since_prev"]] = 11, 600
    for k, val in kw.items():
        v[I[k]] = float(val)
    return v


def main():
    cases = {
        "Ayu, normal status check": vec(events_10m=2),
        "Ayu works late, 1 paper": vec(hour_local=22, off_hours=1, events_10m=3, distinct_papers_1h=1),
        "3 denied clicks": vec(events_10m=3, denied_10m=3),
        "Rohan, 5 early releases": vec(events_10m=5, denied_10m=5, early_release_1h=5, release_req_1h=5),
        "Swapped file detected": vec(events_10m=1, failed_10m=1, integrity_fail_1h=1),
        "Night, 6 papers, 16 calls": vec(hour_local=2, off_hours=1, events_10m=16, distinct_papers_1h=6),
        "Password guessing x9": vec(events_10m=9, denied_10m=9, auth_fail_10m=9),
    }
    for name, f in cases.items():
        score, reasons = evaluate(f)
        sev = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
        print(f"{name:<28} score {score:>3}  {sev:<6} {', '.join(reasons) or '-'}")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHY RULES AS WELL AS MACHINE LEARNING?
#   Rules are TRANSPARENT: an admin can read exactly why an alert fired ("4 early release
#   attempts in 1 hour"). They catch known attack patterns reliably from the very first
#   event, need no training data, and give the ML models a baseline to beat.
#
# THE 8 RULES (points = how serious)
#   INTEGRITY_FAILURE      80  >= 1 signature / fingerprint / decryption failure in 1 h
#                              (someone tampered with a stored file or manifest)
#   AUTH_FAILURE_BURST     75  >= 8 failed logins or token-less requests in 10 min
#   EARLY_RELEASE_PROBING  75  >= 4 release attempts before the paper was releasable in 1 h
#   BLOCKED_PAPER_ACCESS   70  >= 2 attempts on a frozen/revoked paper or by a restricted account
#   ROLE_PROBING           70  >= 3 actions outside the user's role in 1 h
#   OFF_HOURS_BULK_ACCESS  65  outside 08:00-20:00 IST AND >= 5 different papers in 1 h
#   HIGH_REQUEST_RATE      45  >= 15 requests in 10 min
#   REPEATED_DENIALS       40  >= 3 denied requests in 10 min
#
# SCORE
#   score = points of the strongest rule + 5 for each extra rule that also fired, max 100.
#   Severity: HIGH >= 70, MEDIUM >= 40, otherwise LOW.
#   So a single REPEATED_DENIALS (40) is MEDIUM: worth a look. EARLY_RELEASE_PROBING plus
#   REPEATED_DENIALS = 75 + 5 = 80: HIGH.
#
# FAIRNESS: NIGHT WORK ALONE IS NOT SUSPICIOUS
#   The only time-based rule needs night AND many different papers. Ayu checking one paper
#   at 22:00 scores 0. (An earlier version of the ML model learned "night = attack"; see
#   04_random_forest.py for how that was fixed.)
#
# THE THRESHOLDS ARE PROTOTYPE VALUES
#   They were chosen against the synthetic test scenarios, documented, and covered by
#   tests. A real university would tune them on its own logs.
#
# EXAMPLE STORY
#   Rohan's 5 early release clicks give EARLY_RELEASE_PROBING + REPEATED_DENIALS = 80, HIGH.
#   The alert text shows both reason codes, so the admin immediately knows what he tried.
# =====================================================================================
