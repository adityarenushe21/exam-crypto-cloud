# Putting the 3 detectors together, and grouping alerts so the admin is not flooded
# Real code in the project: ansh/threatdetect/scoring.py, alerts.py, watcher.py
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
# Each event gets three scores:
#   rules (0-100), Random Forest (0-100), Isolation Forest (0-65)
# Final score = the biggest of the three.
#
# Why the biggest and not the average? If the rules clearly see tampering
# (score 80) but the other two say 0, the average would be about 27 and the
# attack would be missed. With "biggest", any one detector can raise the alarm.
# (In our comparison tests the average gave fewer false alarms, but missed a
# few attacks, so we chose safety. See extratest/.)
#
#   70+ = HIGH    -> suggest blocking the account (an admin must agree)
#   40+ = MEDIUM  -> ask an admin to review
#   below = LOW   -> no alert
# The AI never blocks anyone by itself.
#
# Grouping: one attack makes many events. Without grouping, Rohan's clicks would
# give 6 separate alerts and admins would start ignoring them. So events from the
# same person within 10 minutes go into one alert.
# - If a new event is worse, the alert is upgraded (escalated), e.g. MEDIUM to HIGH.
# - If it is a different kind of attack, a new alert is opened.
#
# The watcher checks the audit log every 2 seconds, and HIGH alerts are also
# saved on the blockchain (06_salted_risk_flags.py).
