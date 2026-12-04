# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 5: the AI detectors against each other, ways of combining them, thresholds, fairness and
alert grouping. Uses Ansh's REAL threatdetect code on LABELLED SYNTHETIC data (train seed 1, test seed 2,
the same split as ai_detection/reports/evaluation.md).
    python extratest/comparisons/c5_ai_detectors_and_fusion.py      (about 3 minutes)
"""

import sys

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from common import ROOT, save, table

sys.path.insert(0, str(ROOT / "ai_detection"))
from threatdetect import rules  # noqa: E402
from threatdetect.evaluate import _episodes, _metrics  # noqa: E402
from threatdetect.features import FEATURES, extract  # noqa: E402
from threatdetect.model import ThreatModel  # noqa: E402
from threatdetect.scoring import IF_WEIGHT, MEDIUM, Scorer  # noqa: E402
from threatdetect.synthetic import ATTACKS, generate  # noqa: E402


def metric_row(name, y, flag, eps, note=""):
    m = _metrics(y, flag.astype(int))
    detected = sum(any(flag[i] for i in idx) for idx in eps.values())
    return [name, f"{m['precision']:.3f}", f"{m['recall']:.3f}", f"{m['f1']:.3f}",
            f"{100 * m['false_positive_rate']:.2f} %", f"{detected}/{len(eps)}", note]


def main():
    tr_ev, tr_y, _ = generate(days=60, seed=1)
    te_ev, te_y, te_sc = generate(days=60, seed=2)
    Xtr, Xte = np.asarray(extract(tr_ev)), np.asarray(extract(te_ev))
    tr_y, te_y = np.asarray(tr_y), np.asarray(te_y)
    model = ThreatModel.train(Xtr, tr_y)
    eps = _episodes(te_y, te_sc)

    rule = np.array([rules.evaluate(x)[0] for x in Xte], dtype=float)
    rf = 100 * model.attack_proba(Xte)
    iso = IF_WEIGHT * model.anomaly(Xte)
    S = {"rules": rule, "rf": rf, "iso": iso}

    # A. single detectors vs combinations
    combos = [
        ("Rules only", S["rules"] >= MEDIUM, "transparent, misses what no rule describes"),
        ("Isolation Forest only", S["iso"] >= MEDIUM, "no labels needed; weakest alone"),
        ("Random Forest only", S["rf"] >= MEDIUM, "learned patterns; more false alarms"),
        ("Rules + RF (max)", np.maximum(S["rules"], S["rf"]) >= MEDIUM, ""),
        ("**All three, max() (ours)**", np.maximum.reduce([S["rules"], S["rf"], S["iso"]]) >= MEDIUM,
         "any detector can raise the alarm"),
        ("All three, average", (S["rules"] + S["rf"] + S["iso"]) / 3 >= MEDIUM, "fewer false alarms, lower recall"),
        ("All three, majority vote (2 of 3)",
         ((S["rules"] >= MEDIUM).astype(int) + (S["rf"] >= MEDIUM) + (S["iso"] >= MEDIUM)) >= 2, "fewer false alarms, lower recall"),
    ]
    rows_a = [metric_row(n, te_y, f, eps, note) for n, f, note in combos]

    # events that only ONE detector flags (what averaging/voting can lose)
    flags = np.vstack([S["rules"] >= MEDIUM, S["rf"] >= MEDIUM, S["iso"] >= MEDIUM])
    att = te_y == 1
    lone = int(((flags.sum(0) == 1) & att).sum())
    avg = (S["rules"] + S["rf"] + S["iso"]) / 3 >= MEDIUM
    lone_lost = int(((flags.sum(0) == 1) & att & ~avg).sum())
    m_max, m_avg = _metrics(te_y, (np.maximum.reduce([S["rules"], S["rf"], S["iso"]]) >= MEDIUM).astype(int)), \
        _metrics(te_y, avg.astype(int))

    # B. per attack type, per detector
    comb = np.maximum.reduce([S["rules"], S["rf"], S["iso"]])
    rows_b = []
    for kind in ATTACKS:
        ks = [idx for (k, _), idx in eps.items() if k == kind]
        cell = lambda s: f"{sum(any(s[i] >= MEDIUM for i in idx) for idx in ks)}/{len(ks)}"  # noqa: E731
        rows_b.append([kind, cell(S["rules"]), cell(S["iso"]), cell(S["rf"]), cell(comb)])

    # C. threshold sweep for the combined score
    rows_c = []
    for t in (30, 40, 50, 60, 70, 80):
        m = _metrics(te_y, (comb >= t).astype(int))
        rows_c.append([f"{t}" + (" (MEDIUM, ours)" if t == MEDIUM else " (HIGH)" if t == 70 else ""),
                       f"{m['precision']:.3f}", f"{m['recall']:.3f}", f"{100 * m['false_positive_rate']:.2f} %",
                       m["confusion"]["fp"]])

    # D. fairness: Random Forest with vs without time-of-day features
    night = np.array([x[FEATURES.index("off_hours")] == 1 for x in Xte])
    normal = te_y == 0
    rf_time = RandomForestClassifier(n_estimators=200, max_depth=8, min_samples_leaf=2, class_weight="balanced",
                                     random_state=7).fit(Xtr, tr_y)
    p_time = 100 * rf_time.predict_proba(Xte)[:, 1]
    rows_d = []
    for name, p in (("RF WITH hour/off-hours/weekend", p_time), ("**RF WITHOUT time features (ours)**", rf)):
        fa_n = (p[normal & night] >= MEDIUM).mean() if (normal & night).any() else 0
        fa_d = (p[normal & ~night] >= MEDIUM).mean()
        rec = (p[te_y == 1] >= MEDIUM).mean()
        rows_d.append([name, f"{100 * fa_n:.2f} %", f"{100 * fa_d:.2f} %", f"{rec:.3f}"])

    # E. alert grouping
    raw = int((comb >= MEDIUM).sum())
    alerts = Scorer(model=model).process_all(te_ev)
    rows_e = [["Events scoring MEDIUM or HIGH (one ping each)", raw],
              ["Alerts after grouping per person within 10 minutes (ours)", len(alerts)],
              ["Attack episodes in the test data", len(eps)],
              ["Reduction for the admin", f"{100 * (1 - len(alerts) / max(raw, 1)):.0f} % fewer items to review"]]

    body = f"""
Data: **labelled synthetic** audit events (`ai_detection/threatdetect/synthetic.py`): training run seed 1
({len(tr_y)} events, {int(tr_y.sum())} attack), independent test run seed 2 ({len(te_y)} events,
{int(te_y.sum())} attack, {len(eps)} attack episodes of {len(ATTACKS)} types). An event is "flagged" when its score
is >= {MEDIUM} (MEDIUM). FPR = share of normal events wrongly flagged. Episode = one complete attack; it counts as
detected if any of its events is flagged.

## A. Single detectors vs ways of combining them

{table(["Detector / combination", "Precision", "Recall", "F1", "False-positive rate", "Episodes detected", "Note"],
       rows_a, ["---", "---:", "---:", "---:", "---:", ":-:", "---"])}

## B. Episodes detected per attack type

{table(["Attack type", "Rules", "Isolation Forest", "Random Forest", "Combined (ours)"], rows_b,
       ["---", ":-:", ":-:", ":-:", ":-:"])}

## C. Choosing the alert threshold (combined score)

{table(["Threshold", "Precision", "Recall", "False-positive rate", "False alarms"], rows_c,
       ["---", "---:", "---:", "---:", "---:"])}

## D. Fairness: does the model blame people for working at night?

{table(["Model", "False alarms on normal NIGHT events", "False alarms on normal DAY events", "Recall on attacks"],
       rows_d, ["---", "---:", "---:", "---:"])}

## E. Alert grouping

{table(["Measure", "Value"], rows_e, ["---", "---:"])}

## What this shows

1. **The detectors complement each other** (tables A and B). The Isolation Forest is weak alone (it finds 0 of 6
   tampering and 0 of 6 off-hours episodes) but adds unlabelled "unusual" signals; the Random Forest finds the
   most attack events; rules are the most precise.
2. **Combining with max() gives the highest recall ({m_max['recall']:.3f})** of the three-detector options, but
   it is **not the best F1 on this data.** Averaging the three scores reaches F1 {m_avg['f1']:.3f} with far fewer
   false alarms ({100 * m_avg['false_positive_rate']:.2f} % vs {100 * m_max['false_positive_rate']:.2f} %) and still
   detects every episode here. The difference: {lone} attack events are flagged by only ONE detector, and averaging
   drops {lone_lost} of them. We keep max() as a design rule ("any single strong detector, such as an integrity
   failure seen only by the rules, must be able to raise the alarm") and accept more reviews. With real logs,
   averaging or a tuned weighting should be re-tested (a good item for future work).
3. **Rules alone look almost perfect here** (precision {rows_a[0][1]}, 36/36 episodes). That is a warning sign, not
   a victory: the synthetic attacks were written by the same team that wrote the rules. Real, new attacks are
   what the two ML models are for.
4. **Threshold 40 (MEDIUM)** keeps recall high; raising it trades recall for fewer false alarms (table C). HIGH
   (70) only RECOMMENDS a restriction; a human approves it.
5. **Fairness (table D):** with time-of-day inputs, the Random Forest wrongly flags
   {rows_d[0][1]} of normal night events; without them, {rows_d[1][1]}. The price is a few more false alarms in the
   daytime ({rows_d[0][2]} -> {rows_d[1][2]}). This reproduces, on the current data, the project's original
   finding (night false alarms 9.5 % -> 0.7 % on the older data set).
6. **Grouping** turns {raw} flagged events into {len(alerts)} incidents for the admin.
7. **Limit:** synthetic data, so all numbers are optimistic. They prove the pipeline works and compare the
   designs fairly on the same data; they are not a measure of real-world accuracy.
"""
    save("c5_ai_detectors_and_fusion", "Comparison 5: AI detectors, fusion methods, thresholds, fairness", body)


if __name__ == "__main__":
    main()
