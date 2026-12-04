# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
# Runs every extra algorithm file one after another and reports which ones passed.
#   python extra/run_all.py
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
files = [p for folder in ("crypto", "access_control", "blockchain", "ai")
         for p in sorted((HERE / folder).glob("[0-9][0-9]_*.py"))]
files += sorted((HERE / "ai" / "rules").glob("rule_[0-9]_*.py"))
failed = []
for f in files:
    print(f"\n{'=' * 78}\n{f.relative_to(HERE.parent)}\n{'=' * 78}")
    if subprocess.run([sys.executable, str(f)]).returncode != 0:
        failed.append(f.name)
print(f"\n{len(files) - len(failed)}/{len(files)} files ran successfully.", "Failed: " + ", ".join(failed) if failed else "")
sys.exit(1 if failed else 0)
