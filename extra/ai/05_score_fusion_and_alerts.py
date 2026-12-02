# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: combining the 3 detectors + alert grouping and escalation
# Part of: AI-based threat detection (Ansh Sahni)
# Real project code: ansh/threatdetect/scoring.py (Scorer), alerts.py, watcher.py
#
# Run:  python extra/ai/05_score_fusion_and_alerts.py   (standard library only)

from datetime import datetime, timedelta, timezone

HIGH, MEDIUM, IF_WEIGHT = 70, 40, 65
SUPPRESS_WINDOW = timedelta(minutes=10)
MAJOR = {"INTEGRITY_FAILURE", "AUTH_FAILURE_BURST", "EARLY_RELEASE_PROBING", "BLOCKED_PAPER_ACCESS",
         "ROLE_PROBING", "OFF_HOURS_BULK_ACCESS"}               # named attacks (rule points >= 65)
ACTIONS = {"HIGH": "TEMPORARY_RESTRICT (human review)", "MEDIUM": "REVIEW", "LOW": "ALLOW"}


def severity(score):
    return "HIGH" if score >= HIGH else "MEDIUM" if score >= MEDIUM else "LOW"


def fuse(rule_score, rule_reasons, rf_prob, if_anomaly):
    risk = round(max(rule_score, 100 * rf_prob, IF_WEIGHT * if_anomaly))
    reasons = list(rule_reasons)
    if if_anomaly >= 0.75:
        reasons.append("UNUSUAL_BEHAVIOUR")
    if not reasons and risk >= MEDIUM:            # every alert must say which detector raised it
        reasons = ["LEARNED_ATTACK_PATTERN" if 100 * rf_prob >= IF_WEIGHT * if_anomaly else "UNUSUAL_BEHAVIOUR"]
    return risk, reasons


class AlertGrouper:
    def __init__(self):
        self.open = {}                            # actor -> (alert, time of last related event)
        self.alerts = []

    def process(self, actor, ts, risk, reasons):
        if severity(risk) == "LOW":
            return "no alert (LOW)"
        prev = self.open.get(actor)
        if prev and ts - prev[1] <= SUPPRESS_WINDOW:
            a = prev[0]
            prev_major = set(a["reasons"]) & MAJOR
            if not (prev_major and (set(reasons) & MAJOR) - prev_major):     # same incident
                a["suppressed"] += 1
                new = [r for r in reasons if r not in a["reasons"]]
                self.open[actor] = (a, ts)
                if risk > a["risk"] or new:
                    old = f"{a['risk']} {a['severity']}"
                    a["risk"] = max(a["risk"], risk)
                    a["severity"] = severity(a["risk"])
                    a["reasons"] = reasons + [r for r in a["reasons"] if r not in reasons]
                    return f"ESCALATED alert #{a['id']}: {old} -> {a['risk']} {a['severity']}"
                return f"grouped into alert #{a['id']} (suppressed {a['suppressed']})"
        a = {"id": len(self.alerts) + 1, "actor": actor, "risk": risk, "severity": severity(risk),
             "reasons": reasons, "suppressed": 0}
        self.alerts.append(a)
        self.open[actor] = (a, ts)
        return f"NEW alert #{a['id']}: {risk} {a['severity']} {reasons} -> {ACTIONS[a['severity']]}"


def main():
    print("Fusion = max(rules, 100 x RF probability, 65 x IF anomaly):")
    for label, args in [("only rules fire", (80, ["EARLY_RELEASE_PROBING"], 0.10, 0.2)),
                        ("only Random Forest", (0, [], 0.85, 0.3)),
                        ("only Isolation Forest (max)", (0, [], 0.05, 1.0)),
                        ("nothing unusual", (0, [], 0.02, 0.1))]:
        r, why = fuse(*args)
        print(f"  {label:<28} -> risk {r:>3} {severity(r):<6} {why}")

    print("\nRohan's morning, one event at a time:")
    g, t = AlertGrouper(), datetime(2026, 12, 10, 3, 32, tzinfo=timezone.utc)
    timeline = [(0, 40, ["REPEATED_DENIALS"]), (1, 40, ["REPEATED_DENIALS"]),
                (2, 80, ["EARLY_RELEASE_PROBING", "REPEATED_DENIALS"]), (3, 80, ["EARLY_RELEASE_PROBING"]),
                (5, 75, ["ROLE_PROBING", "REPEATED_DENIALS"]), (30, 40, ["REPEATED_DENIALS"])]
    for minute, risk, reasons in timeline:
        print(f"  +{minute:>2} min risk {risk:>3}: {g.process('rohan', t + timedelta(minutes=minute), risk, reasons)}")
    print(f"\n6 risky events -> {len(g.alerts)} alerts for the admin instead of 6.")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# THREE DETECTORS, ONE SCORE
#   For every audit event:
#     rules         -> rule score 0-100 + reason codes       (02_rule_engine.py)
#     Random Forest -> attack probability 0-1                 (04_random_forest.py)
#     Isolation F.  -> anomaly 0-1                            (03_isolation_forest.py)
#   risk = max(rule score, 100 x RF probability, 65 x IF anomaly)
#
# WHY max() AND NOT AN AVERAGE?
#   Each detector sees different things. An average would let two quiet detectors HIDE a
#   loud one: a clear integrity failure (rules 80) averaged with 0 and 0 would be 27 (LOW).
#   With max(), any single detector can raise the alarm. The noisiest one (Isolation
#   Forest) is capped at 65 so it can only ever ask for a REVIEW.
#
# SEVERITY AND ACTION
#   HIGH   >= 70 -> TEMPORARY_RESTRICT recommended (an admin reviews and decides)
#   MEDIUM >= 40 -> REVIEW
#   LOW    <  40 -> ALLOW, no alert
#   The AI never blocks anyone by itself; Nayan's dashboard shows the alert and an admin
#   restricts the account if needed (see extra/access_control/04_account_lockout.py).
#
# EXPLAINABLE ALERTS
#   Every alert lists reason codes (from rules, or LEARNED_ATTACK_PATTERN /
#   UNUSUAL_BEHAVIOUR from the models), the top 3 Random Forest features, and each
#   detector's component score. The admin sees WHY, not just a number.
#
# ALERT GROUPING (fighting "alert fatigue")
#   One attack produces many events. Without grouping, Rohan's 5 clicks would give 5 alerts
#   and admins would start ignoring them. Rule: one open alert per person; risky events
#   from the same person within 10 minutes of the last related event are folded into it
#   (suppressed_count goes up).
#
# ESCALATION (never hide something worse)
#   If a folded event is MORE serious (higher score or a new reason code), the open alert is
#   upgraded in place: score, severity, reasons and explanation, and the change is recorded
#   in its history. In the demo, a MEDIUM "repeated denials" alert becomes HIGH when early
#   release probing starts.
#
# A DIFFERENT ATTACK = A NEW ALERT
#   If the open alert names one major attack (e.g. EARLY_RELEASE_PROBING) and the new event
#   names a DIFFERENT major attack (e.g. ROLE_PROBING), a separate alert is opened. Two
#   attacks must never look like one.
#
# LIVE OPERATION
#   watcher.py reads new events from the signed audit log every 2 seconds, scores them,
#   saves alerts, and sends alerts that become HIGH to the blockchain (06_salted_risk_flags.py).
#   The dashboard shows them on the Alerts page.
#
# EXAMPLE STORY
#   09:02 Rohan gets 3 denials -> MEDIUM alert #1. 09:04 he probes early release -> alert #1
#   escalates to HIGH. 09:07 he tries actions outside his role -> new alert #2 (different
#   attack). 09:32 a new denial, more than 10 minutes later -> new alert #3. The admin sees 3
#   clear incidents instead of 6 separate pings.
# =====================================================================================
