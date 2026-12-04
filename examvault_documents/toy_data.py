# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ===== ExamVault | Toy data helper =====
# Description:
#   1. Makes small fake normal and attack feature rows for files 05 and 06.
#   2. Not real data - only for the demonstration.
# Used by: 05_ml_isolation_forest.py, 06_ml_random_forest.py
#

# Small fake (synthetic) data for the AI demo files in this folder.
# The real project makes its own synthetic logs in ai_detection/threatdetect/synthetic.py
import numpy as np

FEATURES = ["hour_local", "off_hours", "weekend", "events_10m", "denied_10m", "failed_10m",
            "auth_fail_10m", "early_release_1h", "integrity_fail_1h", "role_denied_1h",
            "blocked_paper_1h", "release_req_1h", "distinct_papers_1h", "secs_since_prev",
            "is_release_request", "is_upload", "is_denied", "is_failed"]
I = {n: i for i, n in enumerate(FEATURES)}


def normal(rng, n, night_share=0.1):
    """Normal staff behaviour. night_share = how many of them work at night."""
    X = np.zeros((n, len(FEATURES)))
    night = rng.random(n) < night_share
    X[:, I["hour_local"]] = np.where(night, rng.integers(20, 24, n), rng.integers(8, 20, n))
    X[:, I["off_hours"]] = night
    X[:, I["weekend"]] = rng.random(n) < 0.1
    X[:, I["events_10m"]] = rng.integers(1, 6, n)
    X[:, I["denied_10m"]] = rng.random(n) < 0.05
    X[:, I["release_req_1h"]] = rng.integers(0, 2, n)
    X[:, I["distinct_papers_1h"]] = rng.integers(1, 3, n)
    X[:, I["secs_since_prev"]] = rng.uniform(30, 3600, n)
    X[:, I["is_release_request"]] = rng.random(n) < 0.2
    X[:, I["is_upload"]] = rng.random(n) < 0.1
    X[:, I["is_denied"]] = X[:, I["denied_10m"]]
    return X


def attack(rng, n):
    """Attacks: early release tries, password guessing, role probing, and night bulk access."""
    X = normal(rng, n, night_share=0.3)
    kind = rng.integers(0, 4, n)
    X[:, I["secs_since_prev"]] = rng.uniform(1, 40, n)
    X[:, I["events_10m"]] = rng.integers(4, 20, n)
    X[:, I["denied_10m"]] = rng.integers(2, 10, n)
    X[:, I["is_denied"]] = 1
    X[kind == 0, I["early_release_1h"]] = rng.integers(2, 8, (kind == 0).sum())
    X[kind == 0, I["is_release_request"]] = 1
    X[kind == 1, I["auth_fail_10m"]] = rng.integers(3, 12, (kind == 1).sum())
    X[kind == 2, I["role_denied_1h"]] = rng.integers(2, 6, (kind == 2).sum())
    bulk = kind == 3                       # looks normal, except: night + many papers
    X[bulk] = normal(rng, bulk.sum(), night_share=1.0)
    X[bulk, I["distinct_papers_1h"]] = rng.integers(3, 10, bulk.sum())
    return X
