# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | The eight AI rules and the rule score =====
# Description:
#   1. Each rule counts one kind of event for one person in a 10-minute or 1-hour window.
#   2. Points: 80, 75, 75, 70, 70, 65, 45, 40; score = strongest rule + 5 per extra rule (max 100).
#   3. HIGH >= 70, MEDIUM 40-69, LOW < 40.
#   4. Result in project: precision 0.987, recall 0.849.
# Run: python examvault_documents/04_ai_eight_rules.py
# (A detailed step-by-step explanation is also at the bottom of this file.)

# The 8 AI rules - simple "if this happens, add these points" checks
# Real code in the project: ai_detection/threatdetect/rules.py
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
# What it is
# - 8 simple rules. Each adds points if something suspicious happens.
#
# The 8 rules
# - INTEGRITY_FAILURE (80): file / manifest tampering.
# - AUTH_FAILURE_BURST (75): 8+ failed logins in 10 min.
# - EARLY_RELEASE_PROBING (75): 4+ early release tries in 1 hour.
# - BLOCKED_PAPER_ACCESS (70): 2+ tries on a frozen paper / blocked user.
# - ROLE_PROBING (70): 3+ actions outside role in 1 hour.
# - OFF_HOURS_BULK_ACCESS (65): night AND 5+ different papers.
# - HIGH_REQUEST_RATE (45): 15+ requests in 10 min.
# - REPEATED_DENIALS (40): 3+ denied in 10 min.
#
# Score
# - Strongest rule + 5 for each extra rule (max 100).
# - 70+ = HIGH. 40-69 = MEDIUM. Below 40 = LOW.
#
# Why rules
# - Easy to explain. Work from day one. No training.
#
# Fairness
# - Working late alone = 0 points.
# - Night rule needs night AND many papers.
#
# Note
# - Numbers are our starting values. A real university would tune them.

# Algorithm (formal)
# ------------------
# Algorithm 2: rule scoring
# Input : feature vector x
# Output: score R (0-100), reason codes
# 1. hits <- every rule whose condition is true for x
# 2. if hits is empty: return 0, []
# 3. sort hits by points (highest first)
# 4. R <- min(100, top points + 5 * (number of hits - 1))
# 5. return R, rule names
#
# Formula
# - R(x) = min(100, max P_k + 5(n - 1)), n = rules that fired
#
# Cost
# - O(1): always 8 checks.
#
# Each rule in its own file: extra/ai/rules/
