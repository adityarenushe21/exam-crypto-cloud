# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
r"""Run EVERY test case of the project one by one and save the proof.

    python extratest/run_tests_with_proof.py            # from the repository root, venv active
    python extratest/run_tests_with_proof.py --hardhat  # also the 27 Hardhat contract tests (needs npm install)

What it writes:
    extratest/proof/TEST_PROOF.md       every test case with PASS/FAIL and time, per suite
    extratest/proof/test_results.json   the same data, machine-readable
    extratest/proof/raw/<suite>.txt     the full, unedited console output of every suite

Python suites run with pytest (-v, one line per test, JUnit XML parsed for exact results).
Node suites run with node --test (TAP output parsed). Node packages are taken from the usual
node_modules folder, or from NODE_PATH if that is set.
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "extratest" / "proof"
RAW = OUT / "raw"
NODE = shutil.which("node")
NPX = shutil.which("npx") or shutil.which("npx.cmd")
CHAIN = ROOT / "blockchain" / "examvault"


def py_suite(key, title, owner, folder, target="tests"):
    return {"key": key, "title": title, "owner": owner, "kind": "pytest", "cwd": ROOT / folder,
            "cmd": [sys.executable, "-m", "pytest", target, "-v", "-p", "no:cacheprovider",
                    f"--junitxml={RAW / (key + '.xml')}"]}


def node_suite(key, title, owner, cwd, test_file):
    return {"key": key, "title": title, "owner": owner, "kind": "tap", "cwd": cwd,
            "cmd": [NODE, "--test", "--test-reporter=tap", test_file], "file": Path(test_file).stem}


SUITES = [
    py_suite("core_crypto", "Post-quantum crypto, S3 storage, release service, API", "Aditya Renushe", "core_crypto"),
    py_suite("ai_detection", "AI threat detection", "Aditya Renushe", "ai_detection"),
    py_suite("control_center", "Access control and dashboard", "Aditya Renushe", "control_center"),
    node_suite("blockchain_gateway", "Chain gateway (unit)", "Aditya Renushe, Harsh Kapile", CHAIN / "blockchain",
               "gateway/test/core.test.js"),
    node_suite("blockchain_chronoseal", "ChronoSeal crypto library", "Aditya Renushe, Harsh Kapile", CHAIN / "packages" / "crypto",
               "test/crypto.test.js"),
    py_suite("extra", "extra/ algorithm files (this folder's own tests)", "Aditya Renushe", "extratest",
             "test_extra_algorithms.py"),
]
HARDHAT = {"key": "blockchain_hardhat", "title": "Smart contracts + gateway on a Hardhat chain", "owner": "Aditya Renushe, Harsh Kapile",
           "kind": "mocha", "cwd": CHAIN / "blockchain", "cmd": [NPX or "npx", "hardhat", "test"]}


# ------------------------------------------------------------------ parsers
def parse_junit(path):
    cases = []
    for tc in ET.parse(path).getroot().iter("testcase"):
        outcome = "PASS"
        for tag, name in (("failure", "FAIL"), ("error", "ERROR"), ("skipped", "SKIP")):
            if tc.find(tag) is not None:
                outcome = name
        cls = tc.get("classname", "").split(".")
        cases.append({"file": cls[-2] if len(cls) > 1 else cls[0], "group": cls[-1],
                      "name": tc.get("name"), "outcome": outcome, "seconds": float(tc.get("time", 0))})
    return cases


def parse_tap(text):
    cases, stack = [], []
    for line in text.splitlines():
        m = re.match(r"^(\s*)# Subtest: (.*)$", line)
        if m:
            depth = len(m.group(1)) // 4
            stack = stack[:depth] + [m.group(2)]
            continue
        m = re.match(r"^(\s*)(not ok|ok) \d+ - (.*?)(\s+#\s*(SKIP|TODO).*)?$", line)
        if m:
            depth = len(m.group(1)) // 4
            name = m.group(3)
            cases.append({"depth": depth, "group": " > ".join(stack[:depth]) or "-", "name": name,
                          "outcome": "SKIP" if m.group(5) else ("PASS" if m.group(2) == "ok" else "FAIL"),
                          "seconds": 0.0})
            continue
        m = re.match(r"^\s*duration_ms: ([\d.]+)", line)
        if m and cases:
            cases[-1]["seconds"] = float(m.group(1)) / 1000
    # keep leaf tests only (a describe() block is reported as a test that contains other tests)
    groups = {c["group"].split(" > ")[-1] for c in cases if c["group"] != "-"}
    leaves = [c for c in cases if not (c["name"] in groups and any(x["depth"] > c["depth"] for x in cases))]
    for c in leaves:
        c["file"] = "-"
        c.pop("depth")
    return leaves


def parse_mocha(text):
    cases, group = [], "-"
    for line in text.splitlines():
        m = re.match(r"^\s+(✔|✓|\d+\))\s+(.*?)(\s+\(\d+ms\))?$", line)
        if m:
            cases.append({"file": "-", "group": group, "name": m.group(2),
                          "outcome": "PASS" if m.group(1) in "✔✓" else "FAIL", "seconds": 0.0})
        elif re.match(r"^\s{2,4}\S", line) and not re.search(r"passing|failing|pending", line):
            group = line.strip()
    return cases


# --------------------------------------------------------------------- main
def environment():
    def ver(mod):
        try:
            return __import__(mod).__version__
        except Exception:
            return "not installed"
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True).stdout.strip()
    except OSError:
        commit = "?"
    return {"date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "git_commit": commit, "os": f"{platform.system()} {platform.release()}",
            "machine": platform.machine(), "python": platform.python_version(),
            "cryptography": ver("cryptography"), "scikit_learn": ver("sklearn"), "numpy": ver("numpy"),
            "pytest": ver("pytest"),
            "node": subprocess.run([NODE, "--version"], capture_output=True, text=True).stdout.strip() if NODE else "not found",
            "node_path_env": "set" if os.environ.get("NODE_PATH") else "not set"}


def clean(text: str) -> str:
    """Hide machine-specific absolute paths in saved output."""
    pairs = [(str(ROOT), "."), (sys.executable, "python"), (str(Path.home()), "~")]
    pairs += [(p, "$NODE_PATH") for p in os.environ.get("NODE_PATH", "").split(os.pathsep) if p]
    for path, short in pairs:
        text = text.replace(path, short)
    return text


def run_suite(s):
    t = time.time()
    p = subprocess.run(s["cmd"], cwd=s["cwd"], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=dict(os.environ, PYTHONWARNINGS="ignore", FORCE_COLOR="0"))
    text = p.stdout + p.stderr
    (RAW / f"{s['key']}.txt").write_text(clean(f"$ {' '.join(map(str, s['cmd']))}\n"
                                               f"(cwd: {s['cwd'].relative_to(ROOT)})\n\n" + text), encoding="utf-8")
    if s["kind"] == "pytest":
        xml = RAW / f"{s['key']}.xml"
        cases = parse_junit(xml) if xml.exists() else []
    elif s["kind"] == "tap":
        cases = parse_tap(text)
        for c in cases:
            c["file"] = s["file"]
    else:
        cases = parse_mocha(text)
    return {**{k: s[k] for k in ("key", "title", "owner")}, "exit_code": p.returncode,
            "seconds": round(time.time() - t, 2), "cases": cases,
            "status": "PASS" if p.returncode == 0 and cases and all(c["outcome"] == "PASS" for c in cases) else "FAIL"}


def write_markdown(env, results, not_run):
    total = sum(len(r["cases"]) for r in results)
    passed = sum(c["outcome"] == "PASS" for r in results for c in r["cases"])
    L = ["# Test proof: every test case, run one by one", "",
         "This file is **generated** by `python extratest/run_tests_with_proof.py`. Do not edit it by hand:",
         "run the script again and it is rewritten. The full console output of each suite is in `proof/raw/`.", "",
         "## Environment", "", "| Item | Value |", "| --- | --- |"]
    L += [f"| {k} | {v} |" for k, v in env.items()]
    L += ["", "## Summary", "", "| Suite | Responsible | Test cases | Passed | Failed | Time | Result |",
          "| --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for r in results:
        n = len(r["cases"]); ok = sum(c["outcome"] == "PASS" for c in r["cases"])
        L.append(f"| {r['title']} | {r['owner']} | {n} | {ok} | {n - ok} | {r['seconds']:.1f} s | **{r['status']}** |")
    L.append(f"| **Total** | | **{total}** | **{passed}** | **{total - passed}** | | "
             f"**{'ALL PASS' if passed == total else 'FAILURES'}** |")
    for s in not_run:
        L.append(f"| {s['title']} | {s['owner']} | 27 | - | - | - | NOT RUN here (see note) |")
    if not_run:
        L += ["", "> **Note:** the Hardhat suite needs `npm install` (it downloads Hardhat and the Solidity compiler). "
              "It was not available on the machine that generated this file. Run it with "
              "`python extratest/run_tests_with_proof.py --hardhat` after `./start.sh --real-chain` has installed the "
              "packages once, and this table will include its 27 tests (19 contract + 8 gateway)."]
    for r in results:
        L += ["", f"## {r['title']} ({r['owner']})", "",
              f"Command: `{clean(' '.join(map(str, r['cmd_display'])))}` "
              f"- exit code {r['exit_code']} - raw output: [`raw/{r['key']}.txt`](raw/{r['key']}.txt)", "",
              "| # | File | Group | Test case | Result | Time (s) |", "| ---: | --- | --- | --- | --- | ---: |"]
        for i, c in enumerate(r["cases"], 1):
            L.append(f"| {i} | {c['file']} | {c['group']} | {c['name'].replace('|', '/')} | "
                     f"{'✅ PASS' if c['outcome'] == 'PASS' else '❌ ' + c['outcome']} | {c['seconds']:.3f} |")
    (OUT / "TEST_PROOF.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    return total, passed


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    suites, not_run = list(SUITES), []
    if not NODE:
        not_run += [s for s in suites if s["kind"] == "tap"]
        suites = [s for s in suites if s["kind"] != "tap"]
    if "--hardhat" in sys.argv and (CHAIN / "blockchain" / "node_modules").is_dir():
        suites.append(HARDHAT)
    else:
        not_run.append(HARDHAT)
    env = environment()
    results = []
    for s in suites:
        print(f"running {s['title']} ...", flush=True)
        r = run_suite(s)
        r["cmd_display"] = s["cmd"]
        results.append(r)
        print(f"  {r['status']}: {sum(c['outcome'] == 'PASS' for c in r['cases'])}/{len(r['cases'])} "
              f"test cases in {r['seconds']} s")
    total, passed = write_markdown(env, results, not_run)
    for r in results:
        r["cmd_display"] = clean(" ".join(map(str, r["cmd_display"])))
    (OUT / "test_results.json").write_text(json.dumps({"environment": env, "suites": results,
                                                       "not_run": [s["title"] for s in not_run]},
                                                      indent=2), encoding="utf-8")
    for x in RAW.glob("*.xml"):
        x.unlink()                                  # parsed into the markdown/json; keep the folder tidy
    print(f"\n{passed}/{total} test cases passed. Proof written to {OUT.relative_to(ROOT)}/TEST_PROOF.md")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
