# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Capped hybrid score fusion and severity
# =======================================
# Implemented in: ai_detection/threatdetect/scoring.py
# Novelty link : N3 - capped hybrid score with exact reasons
#
# How it works:
#   - score = max(rule score, 100 x P_RF(attack), 65 x anomaly_IF).
#   - HIGH >= 70, MEDIUM >= 40, LOW below.
#   - Results on held-out synthetic data: recall 0.941, 36/36 episodes caught.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

"""Combine rules + Isolation Forest + Random Forest into one risk score and alert.

risk (0-100) = max(rule_score, 100 * rf_attack_probability, 65 * iforest_anomaly)
  * max(), so any one detector can raise the alarm (rules catch known patterns,
    RF learned patterns, Isolation Forest unusual behaviour nobody labelled).
  * Isolation Forest alone can reach at most 65 = MEDIUM -> REVIEW, never an automatic
    restriction: it is unsupervised and the noisiest signal, so a human looks first.
  * Its anomaly scale starts at the 97th percentile of NORMAL training behaviour.
severity: HIGH >= 70, MEDIUM >= 40, else LOW (prototype thresholds, documented).
action:   HIGH -> TEMPORARY_RESTRICT (human review required), MEDIUM -> REVIEW, LOW -> ALLOW.
"""

import uuid
from datetime import datetime, timedelta, timezone

from . import MODEL_NAME, __version__
from . import rules
from .features import FeatureExtractor
from .schema import ACTIONS, ALERT_SCHEMA_VERSION, fmt_ts, parse_ts

HIGH, MEDIUM = 70, 40
# Named attack patterns (rule score >= 65). A NEW one of these never merges into an alert
# that already names a different one: two different attacks are two alerts.
MAJOR = {name for name, score, *_ in rules.RULES if score >= 65}
IF_WEIGHT = 65
SUPPRESS_WINDOW = timedelta(minutes=10)


def severity(score: int) -> str:
    return "HIGH" if score >= HIGH else "MEDIUM" if score >= MEDIUM else "LOW"


class Scorer:
    """Streaming scorer: feed events in order, get an alert dict for MEDIUM/HIGH ones.
    One alert per actor per incident: further alerts for the same actor within 10 minutes
    of the last one are folded into it (suppressed_count, alert fatigue control), unless
    they name a DIFFERENT attack pattern (MAJOR rules), which opens a new alert. If the new
    event is MORE serious (higher score or a new reason, e.g. EARLY_RELEASE_PROBING after a
    weak "unusual behaviour" alert), the open alert is ESCALATED in place: its score,
    severity, reasons and explanation are upgraded, and the change is recorded in the
    alert's history. A real escalation is therefore never hidden inside a weaker alert."""

    def __init__(self, model=None, store=None):
        self.model = model
        self.store = store           # optional AlertStore: suppression updates are persisted
        self.fx = FeatureExtractor()
        self._recent = {}            # actor -> (open alert, ts of its last related event)
        self.newly_high = []         # alerts that became HIGH by escalation (for on-chain flags)

    @staticmethod
    def scored(e: dict) -> bool:
        """Events the detector deliberately ignores (they stay in the signed audit log):
        a dashboard's automatic refreshes, and demo-only helper actions (the simulated
        custodians / tampering buttons), which are not behaviour of the logged-in user."""
        action = e.get("action") or ""
        return action != "AUTO_REFRESH" and not action.startswith("DEMO_")

    def score_event(self, e: dict) -> dict | None:
        if not self.scored(e):
            return None
        x = self.fx.update(e)
        rule_score, reasons = rules.evaluate(x)
        rf_p = float(self.model.attack_proba([x])[0]) if self.model else 0.0
        an = float(self.model.anomaly([x])[0]) if self.model else 0.0
        risk = int(round(max(rule_score, 100 * rf_p, IF_WEIGHT * an)))
        if an >= 0.75 and "UNUSUAL_BEHAVIOUR" not in reasons:
            reasons = reasons + ["UNUSUAL_BEHAVIOUR"]
        if not reasons and risk >= MEDIUM:          # every alert must say which detector raised it
            reasons = ["LEARNED_ATTACK_PATTERN" if 100 * rf_p >= IF_WEIGHT * an else "UNUSUAL_BEHAVIOUR"]
        return {"x": x, "risk_score": risk, "severity": severity(risk), "reason_codes": reasons,
                "components": {"rules": rule_score, "random_forest": round(rf_p, 4),
                               "isolation_forest": round(an, 4)}}

    def process(self, e: dict) -> dict | None:
        s = self.score_event(e)
        if s is None or s["severity"] == "LOW":
            return None
        ts = parse_ts(e["timestamp_utc"])
        key = FeatureExtractor.actor_key(e)
        prev = self._recent.get(key)
        if prev and ts - prev[1] <= SUPPRESS_WINDOW:
            prev_major = set(prev[0]["reason_codes"]) & MAJOR
            if prev_major and (set(s["reason_codes"]) & MAJOR) - prev_major:
                prev = None                                    # a different attack: new alert
        if prev and ts - prev[1] <= SUPPRESS_WINDOW:
            a = prev[0]
            fields = {"suppressed_count": a["suppressed_count"] + 1, "last_event_seq": e.get("seq")}
            new_reasons = [r for r in s["reason_codes"] if r not in a["reason_codes"]]
            if s["risk_score"] > a["risk_score"] or new_reasons:
                was_high = a["severity"] == "HIGH"
                risk = max(a["risk_score"], s["risk_score"])
                stronger = s["risk_score"] >= a["risk_score"]
                reasons = (s["reason_codes"] + [r for r in a["reason_codes"] if r not in s["reason_codes"]]) \
                    if stronger else (a["reason_codes"] + new_reasons)
                fields.update(risk_score=risk, severity=severity(risk), reason_codes=reasons,
                              recommended_action=ACTIONS[severity(risk)], escalated_at_seq=e.get("seq"))
                if stronger:
                    fields.update(components=s["components"],
                                  top_features=self.model.top_features(s["x"]) if self.model else [])
                if not was_high and fields["severity"] == "HIGH":
                    self.newly_high.append(a)
            a.update(fields)
            self._recent[key] = (a, ts)
            if self.store is not None:
                self.store.escalate(a["alert_id"], **fields)
            return None
        alert = {
            "schema_version": ALERT_SCHEMA_VERSION,
            "alert_id": str(uuid.uuid4()),
            "created_at_utc": fmt_ts(datetime.now(timezone.utc)),
            "event_time_utc": e["timestamp_utc"],
            "event_id": e.get("event_id"),
            "event_seq": e.get("seq"),
            "event_hash": e.get("event_hash"),
            "last_event_seq": e.get("seq"),
            "event_type": e.get("event_type"),
            "paper_id": e.get("paper_id"),
            "actor_id": e.get("actor_id"),
            "actor_role": e.get("actor_role"),
            "risk_score": s["risk_score"],
            "severity": s["severity"],
            "reason_codes": s["reason_codes"],
            "top_features": self.model.top_features(s["x"]) if self.model else [],
            "components": s["components"],
            "recommended_action": ACTIONS[s["severity"]],
            "status": "NEW",
            "suppressed_count": 0,
            "model_name": MODEL_NAME,
            "model_version": __version__,
        }
        self._recent[key] = (alert, ts)
        return alert

    def process_all(self, events):
        return [a for a in (self.process(e) for e in events) if a]
