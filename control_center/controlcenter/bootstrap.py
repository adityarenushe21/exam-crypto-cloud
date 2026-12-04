# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
"""Make the sibling modules importable: <repo>/core_crypto (examcrypto) and <repo>/ai_detection (threatdetect)."""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ADITYA = REPO / "core_crypto"
ANSH = REPO / "ai_detection"


def add_paths() -> None:
    for p in (ADITYA, ANSH):
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))


add_paths()
