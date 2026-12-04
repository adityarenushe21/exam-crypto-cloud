# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Downloads the freely available PDFs listed in papers.json into research_papers/pdf/
# Run from the project folder:  python research_papers/download_papers.py
# The pdf/ folder is in .gitignore, so the PDFs stay on your computer only.

import json
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "pdf"


def main():
    papers = json.loads((HERE / "papers.json").read_text(encoding="utf-8"))
    ok, manual = 0, []
    for p in papers:
        if not p["pdf"]:
            manual.append(p)
            continue
        target = OUT / p["folder"] / p["file"]
        if target.exists():
            print(f"already have {p['id']}")
            ok += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            req = urllib.request.Request(p["pdf"], headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            if not data.startswith(b"%PDF"):
                raise ValueError("the link did not return a PDF")
            target.write_bytes(data)
            print(f"downloaded {p['id']}  {p['title'][:60]}")
            ok += 1
        except Exception as e:
            print(f"could not download {p['id']} ({e}) - open it yourself: {p['link']}")
            manual.append(p)
    print(f"\n{ok} PDFs saved in {OUT}")
    if manual:
        print("\nOpen these yourself (use the MIT-WPU library login if asked):")
        for p in manual:
            print(f"  {p['id']} ({p['year']}) {p['title'][:60]}\n      {p['link']}")


if __name__ == "__main__":
    main()
