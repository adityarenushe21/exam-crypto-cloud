# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | Combined AI score - capped hybrid fusion and alerts =====
# Description:
#   1. score = max(rule score, 100 x Random Forest probability, 65 x Isolation Forest anomaly).
#   2. Events by one person within 10 minutes form one alert, raised in place if a worse event comes.
#   3. HIGH alerts advise restriction and go on-chain as a salted hash; a person decides.
#   4. Result in project: 36/36 attack episodes caught, unseen attack 6/6.
# Run: python examvault_documents/07_ai_combined_score_fusion.py
# (A detailed step-by-step explanation is also at the bottom of this file.)

# Putting the 3 detectors together, and grouping alerts so the admin is not flooded
# Real code in the project: ai_detection/threatdetect/scoring.py, alerts.py, watcher.py
# Run: python extra/ai/05_score_fusion_and_alerts.py

from datetime import datetime, timedelta, timezone

GROUP_WINDOW = timedelta(minutes=10)
BIG_ATTACKS = {"INTEGRITY_FAILURE", "AUTH_FAILURE_BURST", "EARLY_RELEASE_PROBING", "BLOCKED_PAPER_ACCESS",
               "ROLE_PROBING", "OFF_HOURS_BULK_ACCESS"}
ACTION = {"HIGH": "suggest TEMPORARY_RESTRICT (admin decides)", "MEDIUM": "REVIEW", "LOW": "nothing"}


def severity(score):
    return "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"


def fuse(rule_score, rule_reasons, rf_probability, if_anomaly):
    score = round(max(rule_score, 100 * rf_probability, 65 * if_anomaly))
    reasons = list(rule_reasons)
    if if_anomaly >= 0.75:
        reasons.append("UNUSUAL_BEHAVIOUR")
    if not reasons and score >= 40:
        reasons = ["LEARNED_ATTACK_PATTERN" if 100 * rf_probability >= 65 * if_anomaly else "UNUSUAL_BEHAVIOUR"]
    return score, reasons


class AlertGrouper:
    def __init__(self):
        self.open = {}             # person -> (their open alert, time of last event)
        self.alerts = []

    def process(self, who, t, score, reasons):
        if severity(score) == "LOW":
            return "no alert"
        prev = self.open.get(who)
        if prev and t - prev[1] <= GROUP_WINDOW:
            a = prev[0]
            different_attack = (set(a["reasons"]) & BIG_ATTACKS) and ((set(reasons) & BIG_ATTACKS) - set(a["reasons"]))
            if not different_attack:
                a["grouped"] += 1
                self.open[who] = (a, t)
                if score > a["score"]:
                    old = f"{a['score']} {a['level']}"
                    a["score"], a["level"] = score, severity(score)
                    a["reasons"] = reasons + [r for r in a["reasons"] if r not in reasons]
                    return f"ESCALATED alert #{a['id']}: {old} -> {a['score']} {a['level']}"
                return f"added to alert #{a['id']}"
        a = {"id": len(self.alerts) + 1, "score": score, "level": severity(score), "reasons": reasons, "grouped": 0}
        self.alerts.append(a)
        self.open[who] = (a, t)
        return f"NEW alert #{a['id']}: {score} {a['level']} {reasons} -> {ACTION[a['level']]}"


def main():
    print("Combining: score = max(rules, 100 x Random Forest, 65 x Isolation Forest)")
    for label, args in [("only the rules fire", (80, ["EARLY_RELEASE_PROBING"], 0.10, 0.2)),
                        ("only the Random Forest", (0, [], 0.85, 0.3)),
                        ("only the Isolation Forest", (0, [], 0.05, 1.0)),
                        ("nothing unusual", (0, [], 0.02, 0.1))]:
        s, why = fuse(*args)
        print(f"  {label:<26} -> {s:>3} {severity(s):<6} {why}")

    print("\nRohan's morning:")
    g = AlertGrouper()
    t = datetime(2026, 12, 10, 3, 32, tzinfo=timezone.utc)
    for minute, score, reasons in [(0, 40, ["REPEATED_DENIALS"]), (1, 40, ["REPEATED_DENIALS"]),
                                   (2, 80, ["EARLY_RELEASE_PROBING", "REPEATED_DENIALS"]),
                                   (3, 80, ["EARLY_RELEASE_PROBING"]),
                                   (5, 75, ["ROLE_PROBING", "REPEATED_DENIALS"]),
                                   (30, 40, ["REPEATED_DENIALS"])]:
        print(f"  +{minute:>2} min: {g.process('rohan', t + timedelta(minutes=minute), score, reasons)}")
    print(f"\n6 risky events -> {len(g.alerts)} alerts for the admin.")


if __name__ == "__main__":
    main()


# How it works
# ------------
# Three scores per event
# - Rules: 0-100
# - Random Forest: 0-100
# - Isolation Forest: 0-65
#
# Final score
# - = the biggest of the three.
# - Why: if rules see tampering (80) and the others say 0,
#   an average (27) would miss it.
# - Trade-off: more reviews (see extratest/ comparison 5).
#
# Levels
# - 70+ HIGH -> suggest blocking (admin decides).
# - 40+ MEDIUM -> review.
# - Below 40 -> no alert.
# - AI never blocks anyone by itself.
#
# Grouping
# - Same person, within 10 minutes -> one alert.
# - Worse event -> alert upgraded (MEDIUM -> HIGH).
# - Different attack type -> new alert.
#
# What the demo shows
# - 6 risky events -> 3 alerts.
#
# Live
# - Watcher checks the log every 2 s.
# - HIGH alerts also go on the blockchain (file 06).

# Algorithm (formal)
# ------------------
# Algorithm 5: fusion, severity and grouping
# Input : rule score R, forest probability p, anomaly s, open alerts per person
# 1. r = round(max(R, 100 * p, 65 * s))
# 2. if s >= 0.75: add reason UNUSUAL_BEHAVIOUR
# 3. if no reason and r >= 40: add LEARNED_ATTACK_PATTERN (or UNUSUAL_BEHAVIOUR)
# 4. level = HIGH if r >= 70, MEDIUM if r >= 40, else LOW (stop)
# 5. A = this person's open alert if their last event was within 10 min
# 6. if the new event is a DIFFERENT major attack: A = none
# 7. if A: add to A; upgrade it if r is higher or a reason is new (written in A's history)
#    else: create a new alert with reasons, top 3 features and the 3 component scores
# 8. if the alert is HIGH: send a private flag to the blockchain (file 06)
#
# Time sequence (Rohan's 4th early click at 09:36)
# - 09:36:00 release refused -> event written and signed
# - +<=2 s   watcher -> features -> R = 80 (rules 3 + 8)
# - +2 s     r >= 80 -> HIGH; his open MEDIUM alert is upgraded
# - +2 s     dashboard shows it; salted flag sent to the blockchain
# - later    admin reviews and decides
#
# Note
# - The real code also upgrades when a NEW reason appears (this demo keeps only "higher score").
