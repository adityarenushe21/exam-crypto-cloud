# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: Isolation Forest (unsupervised anomaly detection)
# Part of: AI-based threat detection (Ansh Sahni)
# Real project code: ansh/threatdetect/model.py (ThreatModel.train, ThreatModel.anomaly)
#
# Run:  python extra/ai/03_isolation_forest.py
# Needs: pip install scikit-learn numpy   (already installed by start.sh)

import numpy as np
from sklearn.ensemble import IsolationForest

from toy_data import attack, normal

IF_WEIGHT = 65          # Isolation Forest alone can reach at most 65 = MEDIUM


def main():
    rng = np.random.default_rng(7)
    X_normal = normal(rng, 3000)                              # NO labels needed: only normal behaviour
    iforest = IsolationForest(n_estimators=300, contamination="auto", random_state=7).fit(X_normal)

    raw = -iforest.score_samples(X_normal)                    # higher = more unusual
    low, high = np.percentile(raw, 97), np.percentile(raw, 99.9)

    def anomaly(X):
        r = -iforest.score_samples(X)
        return np.clip((r - low) / max(high - low, 1e-9), 0, 1)

    test_normal, test_attack = normal(rng, 1000), attack(rng, 300)
    a_n, a_a = anomaly(test_normal), anomaly(test_attack)
    print("Trained on           : 3000 normal events, 300 trees, no attack labels")
    print(f"Normal events flagged: {(a_n * IF_WEIGHT >= 40).mean():.1%} reach MEDIUM (score >= 40)")
    print(f"Attack events flagged: {(a_a * IF_WEIGHT >= 40).mean():.1%} reach MEDIUM")
    print("Max possible score   :", IF_WEIGHT, "-> never HIGH on its own")

    print("It misses many attacks on its own -> that is why it is one of THREE detectors.")

    # Path length intuition: how many random cuts isolate a point? (averaged over all trees)
    def avg_depth(X):
        return np.mean([t.decision_path(X).sum(axis=1).mean() for t in iforest.estimators_])
    order = np.argsort(-a_a)
    print(f"Avg path length: normal {avg_depth(test_normal[:200]):.1f} nodes, "
          f"most unusual attacks {avg_depth(test_attack[order[:50]]):.1f} nodes (shorter = easier to isolate)")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHAT IT IS
#   Isolation Forest (Liu, Ting and Zhou, 2008) is an UNSUPERVISED anomaly detector: it
#   learns only from normal behaviour and needs no examples of attacks. This matters
#   because real exam-paper attacks are rare and new ones look different from old ones.
#
# THE KEY IDEA: UNUSUAL POINTS ARE EASY TO ISOLATE
#   Build a random tree: pick a random feature and a random split value between its min and
#   max; send points left or right; repeat until every point is alone.
#   - A normal event sits in a dense crowd: many cuts are needed to separate it.
#   - An unusual event (30 requests in 10 minutes, half a second apart) is far from the
#     crowd: one or two cuts isolate it.
#   So the PATH LENGTH from the root to the point is short for anomalies. The demo prints
#   this for one tree.
#
# THE FOREST
#   300 trees, each built on a random sample of 256 events. The anomaly score uses the
#   average path length over all trees, normalised by the expected path length c(n):
#       s(x) = 2 ^ ( - E[h(x)] / c(n) ),   c(n) ~ 2 ln(n-1) + 0.5772 - 2(n-1)/n
#   s close to 1 = anomaly; around 0.5 or lower = normal. sklearn's score_samples returns
#   -s, so the code uses raw = -score_samples(X) (higher = more unusual).
#
# TURNING IT INTO A 0-1 ANOMALY VALUE (no labels involved)
#   anomaly = 0 at the 97th percentile of NORMAL training scores and 1 at the 99.9th,
#   clipped to [0, 1]. So about 3% of normal behaviour gets a non-zero value at all, and
#   only truly extreme behaviour reaches 1.
#
# WHY IT IS CAPPED AT 65 (MEDIUM)
#   Unsupervised detectors are the noisiest signal: "unusual" is not always "malicious"
#   (exam week, a new officer). So risk from the Isolation Forest = 65 x anomaly, at most
#   65 = MEDIUM -> REVIEW. It can never by itself recommend restricting someone; a human
#   looks first. If anomaly >= 0.75 the alert carries the reason UNUSUAL_BEHAVIOUR.
#
# ITS JOB IN THE TEAM OF DETECTORS
#   Rules catch known patterns; the Random Forest catches learned patterns; the Isolation
#   Forest looks for things that are simply unusual. Honest project results on synthetic
#   data (ansh/reports/evaluation.md): on its own it found early-release probing 6/6 and
#   role probing 6/6, credential stuffing 4/6, but tampering 0/6 and off-hours bulk access
#   0/6; event-level recall 0.48 at a 0.8% false-positive rate. Weak alone, useful as an
#   extra signal: the combined system detected 36/36 episodes.
#
# LIMITATION (visible in the demo)
#   Random cuts are spread over each feature's whole range, and many of our features are
#   0/1 flags, so some attacks that differ in only a few features are not isolated
#   quickly. Hence the cap at 65 and the combination with rules and the Random Forest.
#
# EXAMPLE STORY
#   Rohan clicks Release again and again, seconds apart. Compared with thousands of calm
#   normal events, his events are cut off after very few random splits, so the Isolation
#   Forest marks them unusual and raises a MEDIUM alert for review, even before any rule
#   threshold is reached.
# =====================================================================================
