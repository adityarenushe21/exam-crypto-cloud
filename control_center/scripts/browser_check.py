# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
r"""Browser walkthrough of the whole demo (Playwright + Chromium), 25 checks.

Start a FRESH demo server first (demo mode gives the one-click logins and demo buttons):
    ./start.sh --reset --port 8000          (Linux/macOS)   or   .\start.ps1 -Reset   (Windows)
Then, in another terminal (needs: pip install playwright; playwright install chromium):
    python control_center/scripts/browser_check.py http://127.0.0.1:8000 browser_shots

It seals two papers 80 s ahead, tries early release (refused), approves as custodians,
releases (checks the PDF), simulates tampering (refused), and checks that the AI raised
exactly the two expected alerts, that the audit log verifies, and that there are no
JavaScript errors. Takes about 2 minutes because it waits for the release time."""
import re, sys, time
from datetime import datetime, timedelta
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE, SHOTS = sys.argv[1], Path(sys.argv[2] if len(sys.argv) > 2 else "browser_shots"); SCALE = float(sys.argv[3]) if len(sys.argv) > 3 else 1
SHOTS.mkdir(parents=True, exist_ok=True)
errors, results = [], []

def check(name, ok, info=""):
    results.append((name, bool(ok))); print(("PASS " if ok else "FAIL ") + name, info, flush=True)

def quick(page, user):
    page.goto(BASE + "/#/"); page.wait_for_selector(".quicklogin button")
    page.locator(".quicklogin button", has_text=user).click(); page.wait_for_selector("text=Log out")

def logout(page):
    page.get_by_role("button", name="Log out").click(); page.wait_for_selector(".login-form")

def banner(page):
    b = page.locator("#banner"); return b.inner_text() if b.is_visible() else ""

def shot(page, name, full=True):
    time.sleep(0.4); page.screenshot(path=str(SHOTS / name), full_page=full)

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1366, "height": 860}, device_scale_factor=SCALE, accept_downloads=True)
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    page.goto(BASE + "/"); page.wait_for_selector(".quicklogin button")
    check("login page offers one-click demo accounts", page.locator(".quicklogin button").count() == 4)
    shot(page, "01_login.png")

    # authority seals two papers ~80 s ahead using the generated sample
    quick(page, "authority1")
    check("authority lands on Papers", "#/papers" in page.url)
    page.wait_for_selector("#envbar .chip"); check("environment bar shows where it runs", "Storage" in page.locator("#envbar").inner_text() or "S3" in page.locator("#envbar").inner_text())
    opens = datetime.now() + timedelta(seconds=80)
    ids = []
    for exam in ("CS301-ENDSEM", "CS302-ENDSEM"):
        page.fill("input[placeholder='CS301-ENDSEM']", exam)
        page.get_by_role("button", name="Generate sample paper").click()
        page.fill("input[type=datetime-local]", opens.strftime("%Y-%m-%dT%H:%M:%S"))
        page.get_by_role("button", name="Encrypt & seal").click()
        page.wait_for_selector(f".receipt:has-text('Sealed: {exam}')")
        ids.append(re.search(r"pap_[0-9a-f]{16}", page.locator(".receipt").inner_text()).group(0))
    assert ids[0] != ids[1], ids
    check("seal shows a receipt with fingerprint and chain tx", "SHA3-256" in page.locator(".receipt").inner_text())
    shot(page, "02_sealed.png")
    page.get_by_role("link", name="Open its security view").click(); page.wait_for_selector("#checks")
    txt = page.locator("main").inner_text()
    check("security view shows real crypto values", all(k in txt for k in ("ML-KEM-768", "ML-DSA-65", "AES-256-GCM", "SHA3-256")))
    check("stored file looks random (entropy shown)", "bits per byte" in txt)
    shot(page, "03_security_view_locked.png")
    logout(page)

    # officer: early release from the list -> animated checks, refusal
    quick(page, "officer1")
    for i in range(4):
        page.goto(BASE + "/#/papers"); page.wait_for_selector(".paper")
        page.locator(".paper", has_text=ids[0]).get_by_role("button", name="Release").click()
        page.wait_for_selector("#banner.err", timeout=15000)
    check("early release refused in plain English", "Too early" in banner(page), banner(page)[:70])
    check("failed check is shown", page.locator(".check.fail").count() >= 1)
    shot(page, "04_too_early.png")
    page.get_by_role("button", name="Approve as custodians (demo)").click(); page.wait_for_selector("#banner.err")
    check("custodians refused before exam time (TooEarly)", "TooEarly" in banner(page), banner(page)[:70])

    left = (opens - datetime.now()).total_seconds() + 3
    if left > 0: time.sleep(left)
    page.goto(BASE + f"/#/paper/{ids[0]}"); page.wait_for_selector("#checks")
    page.get_by_role("button", name="Approve as custodians (demo)").click(); page.wait_for_selector("#banner.ok")
    check("custodians approve after exam time", "3 of 5" in banner(page), banner(page)[:70])
    page.wait_for_selector(".votes li.ok")
    check("each custodian vote is listed", page.locator("#votes .votes li.ok").count() == 3)
    page.get_by_role("button", name="Release").click()
    page.wait_for_selector(".released", timeout=20000)
    check("release shows released card", "Paper released" in page.locator(".released").inner_text())
    check("decrypted bytes start with %PDF", "%PDF" in page.locator(".released .hex").nth(1).inner_text())
    with page.expect_download() as dl:
        page.locator(".released a", has_text="Download").click()
    check("downloaded file is a PDF", Path(dl.value.path()).read_bytes().startswith(b"%PDF-1.4"))
    check("all checks green after release", page.locator(".check.pass").count() == 7, str(page.locator(".check.pass").count()))
    shot(page, "05_released.png")
    logout(page)

    # admin: tamper paper 2 + approve; officer: refused with TAMPERING DETECTED
    page.on("dialog", lambda d: d.accept())
    quick(page, "admin1")
    page.wait_for_selector("h1:has-text('How ExamVault protects')", timeout=15000)
    check("admin lands on How it works", "#/live" in page.url)
    page.goto(BASE + f"/#/paper/{ids[1]}"); page.wait_for_selector("#checks")
    page.get_by_role("button", name="Simulate tampering (demo)").click(); page.wait_for_selector("#banner.warn"); time.sleep(1)
    print("buttons after tamper:", page.locator("#detail-actions button").all_inner_texts(), flush=True)
    page.get_by_role("button", name="Approve as custodians (demo)").click(); page.wait_for_selector("#banner.ok")
    check("tampered paper shows failed fingerprint check", page.locator(".check.fail[data-id=integrity]").count() == 1)
    logout(page)
    quick(page, "officer1")
    page.goto(BASE + f"/#/paper/{ids[1]}"); page.wait_for_selector("#checks")
    page.get_by_role("button", name="Release").click(); page.wait_for_selector("#banner.err", timeout=15000)
    check("tampered paper refused: TAMPERING DETECTED", "TAMPERING DETECTED" in banner(page), banner(page)[:70])
    shot(page, "06_tamper_refused.png")
    logout(page)

    time.sleep(5)
    quick(page, "admin1"); time.sleep(1.5)
    feed = page.locator(".feed").first.inner_text()
    check("live feed tells the story", "SIMULATED TAMPERING" in feed and "released" in feed, "")
    shot(page, "07_how_it_works.png")
    page.goto(BASE + "/#/alerts"); page.wait_for_selector("h1:has-text('AI alerts')"); time.sleep(1)
    t = page.locator("table").inner_text()
    rows = page.locator("tbody tr").count()
    check("AI: early-release probing alert", "EARLY_RELEASE_PROBING" in t)
    check("AI: tampering alert", "INTEGRITY_FAILURE" in t)
    check("only the two attacks raise alerts", rows == 2, f"{rows} rows")
    shot(page, "08_alerts.png")
    page.goto(BASE + "/#/audit"); page.wait_for_selector("text=Verify signatures & chain")
    page.get_by_role("button", name="Verify signatures & chain").click(); page.wait_for_selector("text=entries: every hash link")
    check("audit log verifies", "valid" in page.locator("main").inner_text())
    shot(page, "09_audit.png")
    m = ctx.new_page(); m.set_viewport_size({"width": 390, "height": 844})
    quick(m, "officer1"); m.goto(BASE + "/#/papers"); m.wait_for_selector(".paper"); time.sleep(0.5)
    sw = m.evaluate("document.documentElement.scrollWidth")
    check("phone width: no horizontal scroll", sw <= 390, str(sw))
    m.screenshot(path=str(SHOTS / "10_phone.png"), full_page=True)
    check("no JavaScript errors", not errors, "; ".join(errors)[:300])
    b.close()

passed = sum(ok for _, ok in results)
print(f"\n{passed}/{len(results)} checks passed")
sys.exit(0 if passed == len(results) else 1)
