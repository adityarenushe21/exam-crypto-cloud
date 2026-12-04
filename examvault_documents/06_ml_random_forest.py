# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | Random Forest - supervised attack detection with exact reasons =====
# Description:
#   1. 200 trees, depth 8, balanced classes, trained on labelled normal + attack events.
#   2. Time-of-day features removed so honest night work is not blamed (night false alarms 9.5 % -> 0.7 %).
#   3. Explanation = exact feature contributions along each tree path.
#   4. Result in project: recall 0.941.
# Run: python examvault_documents/06_ml_random_forest.py
# (A detailed step-by-step explanation is also at the bottom of this file.)

# Random Forest - learns attack patterns from examples, and says why
# Real code in the project: ai_detection/threatdetect/model.py
# Run: python extra/ai/04_random_forest.py

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from toy_data import FEATURES, attack, normal

TIME_FEATURES = ("hour_local", "off_hours", "weekend")
NO_TIME = [i for i, f in enumerate(FEATURES) if f not in TIME_FEATURES]     # 15 features


def train(X, y, cols):
    return RandomForestClassifier(n_estimators=200, max_depth=8, min_samples_leaf=2,
                                  class_weight="balanced", random_state=7).fit(X[:, cols], y)


def contributions(rf, x, cols):
    """Why did it say attack? Follow each tree's path and see which feature moved the answer."""
    bias, contrib = 0.0, np.zeros(len(FEATURES))
    for tree in rf.estimators_:
        t = tree.tree_
        share = t.value[:, 0, :] / t.value[:, 0, :].sum(axis=1, keepdims=True)
        path = tree.decision_path(x[cols].reshape(1, -1)).indices
        bias += share[path[0], 1]
        for parent, child in zip(path[:-1], path[1:]):
            contrib[cols[t.feature[parent]]] += share[child, 1] - share[parent, 1]
    return bias / len(rf.estimators_), contrib / len(rf.estimators_)


def main():
    rng = np.random.default_rng(7)
    y = np.array([0] * 3000 + [1] * 600)
    all_cols = list(range(len(FEATURES)))

    # Old version: no honest night workers in the training data, and the model sees the time
    old = train(np.vstack([normal(rng, 3000, night_share=0.0), attack(rng, 600)]), y, all_cols)
    # Fixed version (ours): night workers in the data, and the time features removed
    rf = train(np.vstack([normal(rng, 3000, night_share=0.15), attack(rng, 600)]), y, NO_TIME)

    night_workers = normal(rng, 2000, night_share=1.0)
    attacks = attack(rng, 500)
    flagged = lambda m, X, cols: (m.predict_proba(X[:, cols])[:, 1] >= 0.4).mean()  # noqa: E731
    print(f"Honest night workers flagged, OLD model  : {flagged(old, night_workers, all_cols):.1%}")
    print(f"Honest night workers flagged, FIXED model: {flagged(rf, night_workers, NO_TIME):.1%}")
    print(f"Attacks caught by the FIXED model        : {flagged(rf, attacks, NO_TIME):.1%}")

    x = attacks[0]
    p = rf.predict_proba(x[NO_TIME].reshape(1, -1))[0, 1]
    bias, c = contributions(rf, x, NO_TIME)
    print(f"\nOne attack event, attack probability {p:.3f}")
    print(f"  bias {bias:.3f} + sum of contributions {c.sum():.3f} = {bias + c.sum():.3f}")
    for i in [j for j in np.argsort(-c)[:3] if c[j] > 0]:
        print(f"  reason: {FEATURES[i]} = {x[i]:.0f} (+{c[i]:.3f})")


if __name__ == "__main__":
    main()


# How it works
# ------------
# What it is
# - Learns from labelled examples (normal / attack).
# - Gives the chance that an event is an attack.
#
# How
# - One tree = a flowchart of yes/no questions.
# - One tree memorises -> so we use 200 trees and average.
# - Max 8 questions deep. Attacks get extra weight (they are rare).
#
# Explaining the answer
# - Follow the event down each tree.
# - See which question pushed it towards "attack".
# - Alert shows top 3 reasons, e.g. early_release_1h = 5.
#
# Night-worker problem (our finding)
# - Old model saw the time of day.
# - Old data: only attacks happened at night.
# - So it learned "night = attack" -> flagged late workers.
#
# Fix
# 1. Added normal night work to training data.
# 2. Removed time features from this model.
# - Night false alarms: 9.5% -> 0.7%.
# - Day false alarms: 1.1% -> 2.2% (small cost).
#
# Limit
# - Training data is synthetic (made up). Shows the method, not real-world accuracy.

# Algorithm (formal)
# ------------------
# Algorithm 4: Random Forest with explanation
# Training
# 1. remove hour, night, weekend -> 15 features
# 2. train 200 trees: depth <= 8, >= 2 samples per leaf, balanced class weights
# Scoring
# 3. p(x) = average of the attack share in the leaf x reaches, over all trees
# Explanation
# 4. in each tree, follow x from root to leaf
# 5. at each split, add (attack share after - attack share before) to that split's feature
# 6. average over trees; show the top 3 positive features
#
# Formula
# - p(x) = bias + sum over features of contribution(feature)   (exact, tested)
#
# Cost
# - scoring O(200 * 8) per event
