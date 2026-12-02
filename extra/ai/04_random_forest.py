# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: Random Forest classifier + explanation + fairness fix
# Part of: AI-based threat detection (Ansh Sahni)
# Real project code: ansh/threatdetect/model.py (ThreatModel.train, attack_proba, contributions)
#
# Run:  python extra/ai/04_random_forest.py
# Needs: pip install scikit-learn numpy   (already installed by start.sh)

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from toy_data import FEATURES, I, attack, normal

TIME_FEATURES = ("hour_local", "off_hours", "weekend")
RF_IDX = [i for i, f in enumerate(FEATURES) if f not in TIME_FEATURES]     # 15 features


def train(X, y, cols):
    return RandomForestClassifier(n_estimators=200, max_depth=8, min_samples_leaf=2,
                                  class_weight="balanced", random_state=7).fit(X[:, cols], y)


def contributions(rf, x, cols):
    """Decision-path explanation: credit each split's change in attack probability to its feature."""
    x = x[cols].reshape(1, -1)
    bias, contrib = 0.0, np.zeros(len(FEATURES))
    for est in rf.estimators_:
        t = est.tree_
        vals = t.value[:, 0, :] / t.value[:, 0, :].sum(axis=1, keepdims=True)
        path = est.decision_path(x).indices
        bias += vals[path[0], 1]
        for parent, child in zip(path[:-1], path[1:]):
            contrib[cols[t.feature[parent]]] += vals[child, 1] - vals[parent, 1]
    n = len(rf.estimators_)
    return bias / n, contrib / n


def main():
    rng = np.random.default_rng(7)
    y = np.array([0] * 3000 + [1] * 600)
    all_cols = list(range(len(FEATURES)))

    # OLD version: normal training data had no honest night work, and the model saw the time.
    X_old = np.vstack([normal(rng, 3000, night_share=0.0), attack(rng, 600)])
    rf_old = train(X_old, y, all_cols)
    # FIXED version (the project's): honest night work in normal data, time of day removed.
    X_new = np.vstack([normal(rng, 3000, night_share=0.15), attack(rng, 600)])
    rf = train(X_new, y, RF_IDX)

    night_worker = normal(rng, 2000, night_share=1.0)       # honest people working late
    test_a = attack(rng, 500)
    flag = lambda m, X, cols: (m.predict_proba(X[:, cols])[:, 1] >= 0.4).mean()
    print(f"Honest night workers flagged, OLD model  : {flag(rf_old, night_worker, all_cols):.1%}")
    print(f"Honest night workers flagged, FIXED model: {flag(rf, night_worker, RF_IDX):.1%}")
    print(f"Attacks caught, FIXED model              : {flag(rf, test_a, RF_IDX):.1%}")
    print("(toy data exaggerates the effect; the project measured 9.5% -> 0.7%)")

    x = test_a[0]
    p = rf.predict_proba(x[RF_IDX].reshape(1, -1))[0, 1]
    bias, c = contributions(rf, x, RF_IDX)
    print(f"\nOne attack event: attack probability {p:.3f}")
    print(f"  bias {bias:.3f} + sum of contributions {c.sum():.3f} = {bias + c.sum():.3f} (exact)")
    for i in [j for j in np.argsort(-c)[:3] if c[j] > 0]:     # only features that pushed UP
        print(f"  top reason: {FEATURES[i]:<18} value {x[i]:>6.1f}  contribution +{c[i]:.3f}")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT IT IS
#   A Random Forest (Breiman, 2001) is a SUPERVISED classifier: it learns from labelled
#   examples (normal = 0, attack = 1) and outputs the probability that a new event is an
#   attack. In ExamVault: 200 decision trees, maximum depth 8.
#
# ONE DECISION TREE
#   A flowchart of yes/no questions learned from data, e.g.
#     "early_release_1h >= 3.5?" yes -> "denied_10m >= 2.5?" yes -> leaf: 97% attack
#   Training picks, at each node, the feature and threshold that best separate attacks from
#   normal events (lowest Gini impurity). Depth 8 = at most 8 questions.
#
# WHY A FOREST
#   One tree memorises its training data (overfits). A forest trains each tree on a random
#   bootstrap sample of events and lets each split consider only a random subset of
#   features. The trees make different mistakes; averaging their votes cancels much of
#   the noise. probability = average of the 200 trees' leaf proportions.
#
# SETTINGS AND WHY
#   n_estimators=200   enough trees for stable probabilities
#   max_depth=8        limits complexity: less overfitting, and explanations stay short
#   min_samples_leaf=2 no leaf for a single odd event
#   class_weight="balanced"  attacks are rare; this stops the model ignoring them
#
# EXPLANATION (why did it say "attack"?)
#   We use the exact decision-path decomposition (Saabas / treeinterpreter). In every tree,
#   follow the event from root to leaf; each split moves the attack probability up or down;
#   credit that change to the split's feature. Averaged over trees:
#       attack probability = bias + sum of feature contributions   (exactly, tested)
#   The alert shows the top 3 features, e.g. "early_release_1h = 5 (+0.41)". SHAP would
#   give similar answers but would add a large dependency.
#
# FAIRNESS FINDING (an honest result of this project)
#   The first model saw the time of day. In the old synthetic data the ONLY night activity
#   was the off-hours attack, so it learned "night = attack" and an ordinary login after
#   8 pm raised a HIGH alert. Two fixes:
#     1. honest night and weekend sessions were added to the normal training data;
#     2. hour_local, off_hours and weekend were REMOVED from the Random Forest's inputs
#        (15 features left), so it judges WHAT the user did, not WHEN.
#   Night-time false alarms fell from 9.5% to 0.7% (HIGH: 0%). Daytime false alarms rose
#   from 1.1% to 2.2%: the honest price of more realistic normal data. A regression test
#   now checks that ordinary night logins are not alerted. Time of day is still used where
#   it is justified: the explicit OFF_HOURS_BULK_ACCESS rule and the capped Isolation
#   Forest. The demo reproduces the same effect on toy data (exaggerated, because the toy
#   data is simpler).
#
# HONEST LIMITATION
#   All training and evaluation data is SYNTHETIC (ansh/threatdetect/synthetic.py), because
#   real attack logs from a university are not available. Project results on that data:
#   36/36 attack episodes detected, 2.05% false-positive rate per event, recall 0.941,
#   precision 0.755. Real deployments would retrain on real logs.
# =====================================================================================
