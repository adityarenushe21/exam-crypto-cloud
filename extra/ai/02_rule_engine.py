# The 8 AI rules - simple "if this happens, add these points" checks
# Real code in the project: ansh/threatdetect/rules.py
# Run: python extra/ai/02_rule_engine.py

FEATURES = ["hour_local", "off_hours", "weekend", "events_10m", "denied_10m", "failed_10m",
            "auth_fail_10m", "early_release_1h", "integrity_fail_1h", "role_denied_1h",
            "blocked_paper_1h", "release_req_1h", "distinct_papers_1h", "secs_since_prev",
            "is_release_request", "is_upload", "is_denied", "is_failed"]
I = {name: i for i, name in enumerate(FEATURES)}

# (name, points, rule)
RULES = [
    ("INTEGRITY_FAILURE",     80, lambda f: f[I["integrity_fail_1h"]] >= 1),   # file or manifest was tampered
    ("AUTH_FAILURE_BURST",    75, lambda f: f[I["auth_fail_10m"]] >= 8),       # 8+ failed logins in 10 min
    ("EARLY_RELEASE_PROBING", 75, lambda f: f[I["early_release_1h"]] >= 4),    # 4+ early release tries in 1 h
    ("BLOCKED_PAPER_ACCESS",  70, lambda f: f[I["blocked_paper_1h"]] >= 2),    # 2+ tries on a frozen paper
    ("ROLE_PROBING",          70, lambda f: f[I["role_denied_1h"]] >= 3),      # 3+ actions outside their role
    ("OFF_HOURS_BULK_ACCESS", 65, lambda f: f[I["off_hours"]] == 1 and f[I["distinct_papers_1h"]] >= 5),
    ("HIGH_REQUEST_RATE",     45, lambda f: f[I["events_10m"]] >= 15),         # 15+ requests in 10 min
    ("REPEATED_DENIALS",      40, lambda f: f[I["denied_10m"]] >= 3),          # 3+ denied in 10 min
]


def evaluate(f):
    hits = sorted([(name, pts) for name, pts, rule in RULES if rule(f)], key=lambda x: -x[1])
    if not hits:
        return 0, []
    score = min(100, hits[0][1] + 5 * (len(hits) - 1))     # strongest rule + 5 for each extra one
    return score, [name for name, _ in hits]


def vec(**values):
    v = [0.0] * len(FEATURES)
    v[I["hour_local"]], v[I["secs_since_prev"]] = 11, 600
    for k, x in values.items():
        v[I[k]] = float(x)
    return v


def main():
    cases = {
        "Ayu, normal check": vec(events_10m=2),
        "Ayu working late, 1 paper": vec(hour_local=22, off_hours=1, events_10m=3, distinct_papers_1h=1),
        "3 denied clicks": vec(events_10m=3, denied_10m=3),
        "Rohan, 5 early releases": vec(events_10m=5, denied_10m=5, early_release_1h=5),
        "File was swapped": vec(events_10m=1, integrity_fail_1h=1),
        "Night, 6 papers, 16 calls": vec(hour_local=2, off_hours=1, events_10m=16, distinct_papers_1h=6),
        "9 wrong passwords": vec(events_10m=9, denied_10m=9, auth_fail_10m=9),
    }
    for name, f in cases.items():
        score, reasons = evaluate(f)
        level = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
        print(f"{name:<27} score {score:>3}  {level:<6} {', '.join(reasons) or '-'}")


if __name__ == "__main__":
    main()


# How it works
# ------------
# These are plain rules, like a checklist. Each one looks at the 18 numbers from
# 01_feature_extraction.py and adds points if something suspicious happened.
#
#   Rule                    Points  When it fires
#   INTEGRITY_FAILURE       80      a signature/fingerprint/decryption check failed (tampering)
#   AUTH_FAILURE_BURST      75      8 or more failed logins in 10 minutes
#   EARLY_RELEASE_PROBING   75      4 or more release tries before exam time in 1 hour
#   BLOCKED_PAPER_ACCESS    70      2 or more tries on a frozen paper or by a blocked user
#   ROLE_PROBING            70      3 or more actions outside the person's role in 1 hour
#   OFF_HOURS_BULK_ACCESS   65      at night (before 8 am / after 8 pm) AND 5+ different papers
#   HIGH_REQUEST_RATE       45      15 or more requests in 10 minutes
#   REPEATED_DENIALS        40      3 or more denied requests in 10 minutes
#
# Score = points of the strongest rule + 5 for every other rule that also fired
# (maximum 100).
#   70 or more = HIGH     40 to 69 = MEDIUM     below 40 = LOW (no alert)
#
# Why rules? They are easy to explain. The admin sees exactly why an alert came
# ("4 early release tries in 1 hour"), and they work from day one with no
# training.
#
# Working late is not a crime: the night rule only fires with night AND many
# different papers. Ayu checking one paper at 10 pm scores 0.
#
# The numbers (8, 4, 3 ...) are our chosen starting values. A real university
# would adjust them using its own logs.
