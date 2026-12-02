# Random Forest - learns attack patterns from examples, and says why
# Real code in the project: ansh/threatdetect/model.py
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
# A Random Forest learns from labelled examples (normal = 0, attack = 1) and then
# gives the chance that a new event is an attack.
#
# One decision tree is like a flowchart of yes/no questions it learned, e.g.
# "early release tries >= 4?" -> yes -> "denied clicks >= 3?" -> yes -> attack.
# One tree alone memorises its training data, so we use 200 trees, each trained
# on a random part of the data, and take the average vote.
# Settings: 200 trees, max 8 questions deep, attacks given extra weight because
# they are rare.
#
# Explaining the answer: we follow the event down each tree and see which
# question pushed the answer towards "attack". Adding these up gives the exact
# probability. The alert shows the top 3 reasons, e.g. "early_release_1h = 5".
#
# The night-worker problem (a real finding in our project):
# The first model could see the time of day. In the old training data the only
# night activity was attacks, so it learned "night = attack" and flagged staff
# working late. We fixed it in two ways:
# 1. added honest night-time work to the normal training data
# 2. removed the time features from this model
# Night false alarms dropped from 9.5% to 0.7%. Daytime false alarms went up a
# little (1.1% to 2.2%). The demo shows the same effect on simple fake data.
#
# All our training data is synthetic (made up), because real attack logs from a
# university are not available. So the numbers show the method works, not
# real-world accuracy.
