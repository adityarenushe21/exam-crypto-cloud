# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
r"""Run all comparison scripts and join their results into one report.

    python extratest/run_comparisons.py          # about 4 minutes (the AI comparison trains models twice)
    python extratest/run_comparisons.py --quick  # skip the slow AI comparison (keeps its last saved result)

Writes extratest/results/<name>.md for each comparison and extratest/COMPARISON_REPORT.md with all of them.
"""

import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = sorted((HERE / "comparisons").glob("c[0-9]_*.py"))


def main():
    failed = []
    for s in SCRIPTS:
        if "--quick" in sys.argv and s.name.startswith("c5_"):
            print(f"skipping {s.name} (--quick)")
            continue
        print(f"running {s.name} ...", flush=True)
        r = subprocess.run([sys.executable, str(s)], cwd=s.parent, capture_output=True, text=True)
        if r.returncode != 0:
            failed.append(s.name)
            print(r.stdout[-2000:], r.stderr[-3000:])
    parts = [p for p in sorted((HERE / "results").glob("c[0-9]_*.md"))]
    head = ["# Comparison report", "",
            f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} on {platform.system()} {platform.machine()}, "
            f"Python {platform.python_version()} by `python extratest/run_comparisons.py`. Every number below was "
            "measured or computed by the scripts in `extratest/comparisons/`; run them again to reproduce.", "",
            "## Contents", ""]
    for p in parts:
        title = p.read_text(encoding="utf-8").splitlines()[0].lstrip("# ")
        head.append(f"- [{title}](results/{p.name})")
    def demote(text):
        return "\n".join("#" + line if line.startswith("#") else line for line in text.splitlines())
    body = "\n\n---\n\n".join(demote(p.read_text(encoding="utf-8")) for p in parts)
    (HERE / "COMPARISON_REPORT.md").write_text("\n".join(head) + "\n\n---\n\n" + body, encoding="utf-8")
    print(f"\n{len(SCRIPTS) - len(failed)}/{len(SCRIPTS)} comparisons ran. Report: extratest/COMPARISON_REPORT.md")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
