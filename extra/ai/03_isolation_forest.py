# Isolation Forest - finds "unusual" behaviour without being shown any attacks
# Real code in the project: ansh/threatdetect/model.py
# Run: python extra/ai/03_isolation_forest.py

import numpy as np
from sklearn.ensemble import IsolationForest

from toy_data import attack, normal


def main():
    rng = np.random.default_rng(7)
    train = normal(rng, 3000)                       # only normal behaviour, no attack examples
    forest = IsolationForest(n_estimators=300, random_state=7).fit(train)

    raw = -forest.score_samples(train)              # bigger = more unusual
    low, high = np.percentile(raw, 97), np.percentile(raw, 99.9)

    def score(X):                                   # 0 to 65
        r = -forest.score_samples(X)
        return 65 * np.clip((r - low) / (high - low), 0, 1)

    print("Trained on           : 3000 normal events, 300 trees")
    print(f"Normal events flagged: {(score(normal(rng, 1000)) >= 40).mean():.1%}")
    print(f"Attack events flagged: {(score(attack(rng, 300)) >= 40).mean():.1%}")
    print("Max possible score   : 65 -> it can raise MEDIUM, never HIGH")


if __name__ == "__main__":
    main()


# How it works
# ------------
# This model is trained only on normal behaviour. Nobody has to give it examples
# of attacks, which is useful because real attacks are rare and new ones look
# different from old ones.
#
# The idea: an unusual point is easy to separate from the crowd.
# Each tree keeps cutting the data at random places (random feature, random
# value). A normal event sits inside a big crowd, so it takes many cuts to get
# it alone. An unusual event (like 20 clicks in a few seconds) gets separated
# after only a few cuts. Fewer cuts = more unusual.
#
# We use 300 trees and take the average. The result is turned into a score from
# 0 to 65:
# - 0 for anything up to the 97th percentile of normal behaviour
# - 65 for the most extreme cases
#
# Why only up to 65 (MEDIUM)? "Unusual" is not always "bad" (exam week, a new
# officer). So this model can only ask for a review. It can never recommend
# blocking someone on its own.
#
# It is the weakest of our three detectors when used alone (in the project's
# test it missed all the tampering and night bulk attacks), which is exactly why
# it is combined with the rules and the Random Forest.
