# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Shared helpers for the comparison scripts: timing, markdown tables, environment line."""

import platform
import statistics
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "extratest" / "results"


def median_ms(fn, runs=50, warmup=3):
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return statistics.median(times)


def table(headers, rows, align=None):
    align = align or ["---"] * len(headers)
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join(align) + " |"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def env_line():
    import cryptography
    from cryptography.hazmat.backends import default_backend
    return (f"Measured on {platform.system()} {platform.machine()}, Python {platform.python_version()}, "
            f"cryptography {cryptography.__version__} ({default_backend().openssl_version_text()}).")


def save(name, title, body):
    RESULTS.mkdir(parents=True, exist_ok=True)
    text = f"# {title}\n\n{body.strip()}\n"
    (RESULTS / f"{name}.md").write_text(text, encoding="utf-8")
    print(text)
    return text
