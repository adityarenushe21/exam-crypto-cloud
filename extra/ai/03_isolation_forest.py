# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Isolation Forest - finds "unusual" behaviour without being shown any attacks
# Real code in the project: ai_detection/threatdetect/model.py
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
# What it is
# - Finds "unusual" behaviour.
# - Trained only on normal behaviour. No attack examples needed.
#
# Idea
# - Trees cut the data at random places.
# - Normal event = in a crowd = many cuts to isolate.
# - Unusual event = far away = few cuts.
# - Fewer cuts = more unusual.
#
# Our settings
# - 300 trees.
# - Score 0 to 65.
# - 0 up to the 97th percentile of normal; 65 for the most extreme.
#
# Why max 65 (MEDIUM)
# - Unusual is not always bad (exam week, new staff).
# - It can only ask for a review, never suggest blocking.
#
# Limit (stated openly)
# - Weakest detector alone (missed tampering and night bulk attacks in our test).
# - That is why it is combined with rules + Random Forest.

# Algorithm (formal)
# ------------------
# Algorithm 3: Isolation Forest
# Training (once, on normal events only)
# 1. build 300 trees; each tree takes a random sample (up to 256 rows)
# 2. each tree splits on a random feature at a random value until points are alone
# 3. raw(x) = anomaly value from the average path length over all trees
# 4. low = 97th percentile of raw on normal data; high = 99.9th percentile
# Scoring (every event)
# 5. s(x) = clip((raw(x) - low) / (high - low), 0, 1)
# 6. contribution to risk = 65 * s(x)
#
# Formula (Liu, Ting and Zhou, 2008)
# - anomaly(x) = 2 ^ ( -E[h(x)] / c(n) )
# - E[h(x)] = average path length, c(n) = expected path length for n points
# - short path -> value near 1 -> unusual
#
# Cost
# - training O(300 * 256 * log 256); scoring O(300 * log 256) per event
