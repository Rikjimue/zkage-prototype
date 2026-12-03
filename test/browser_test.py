"""Browser test of the real pages (requires `npm start` and `pip install playwright`).

Part A: passkey vault on the wallet page, using Chrome's virtual authenticator
        with PRF (stands in for Windows Hello / Touch ID).
Part B: full join flow on the forum through the wallet popup. Uses passphrase
        mode, because a virtual authenticator is attached to a single tab and
        the popup is a separate tab.

Run: python test/browser_test.py [--headed] [--shots DIR]
     ZKAGE_PORT_BASE=5000 if the demo runs on other ports.
Uses the system Chrome (or Edge on Windows); set CHROME_PATH to override.
"""
import os
import random
import shutil
import sys
from datetime import date
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect

BASE = int(os.environ.get("ZKAGE_PORT_BASE", "4000"))
WALLET = f"http://localhost:{BASE + 1}"
FORUM = f"http://localhost:{BASE + 2}"
CELLAR = f"http://localhost:{BASE + 4}"
TAG = "%04d" % random.randrange(10000)  # unique names: one test ID per person
PASS = "correct horse battery"
ISSUE_TIMEOUT = 180_000  # includes the in-browser ZK proof (15-40 s)
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else None
HEADED = "--headed" in sys.argv


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)


def birthdate(years):
    t = date.today()
    return t.replace(year=t.year - years).isoformat()


def get_test_id(page, name, years):
    page.fill("#mock-name", name)
    page.fill("#mock-birthdate", birthdate(years))
    page.click("#mock-form button[type=submit]")
    expect(page.locator("#idcard")).to_be_visible()


def part_a(browser):
    ctx = browser.new_context()
    page = ctx.new_page()
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal",
        "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True,
        "hasPrf": True, "automaticPresenceSimulation": True}})
    page.goto(WALLET)
    shot(page, "a1-wallet-setup")
    page.click("#btn-passkey")
    expect(page.locator("#step-1-done")).to_contain_text("passkey")
    get_test_id(page, f"Alex Adult {TAG}", 30)
    shot(page, "a2-test-id")
    page.click("#btn-issue")
    expect(page.locator("#issue-progress")).to_contain_text("Proving", timeout=30000)
    shot(page, "a3-proving")
    expect(page.locator("#credential-view")).to_be_visible(timeout=ISSUE_TIMEOUT)
    expect(page.locator("#cred-flags .flag.yes")).to_have_count(3)
    assert page.evaluate("sessionStorage.getItem('zkage.pendingMockId')") is None, "test ID should be deleted"
    stored = page.evaluate("localStorage.getItem('zkage.credential.v1')")
    assert "Alex" not in stored and "age_over" not in stored, "credential must be encrypted at rest"
    # Reload and unlock again through the passkey: same PRF output -> same key.
    page.reload()
    ok = page.evaluate("""async () => {
        const v = await import('/vault.js');
        const key = await v.unlock();
        const c = await v.loadCredential(key);
        return c.attrs.age_over_18 === true && typeof c.link_secret === 'string';
    }""")
    assert ok, "passkey unlock after reload failed"
    shot(page, "a4-credential")
    print("  ✓ A: passkey + PRF vault: setup, ZK prove-to-issue, encrypted at rest, unlock after reload")
    ctx.close()


def join(page, site, username):
    page.goto(site)
    page.fill("#username", username)
    with page.expect_popup() as pop:
        page.click("#join-btn")
    popup = pop.value
    expect(popup.locator("#request")).to_be_visible(timeout=10000)
    return popup


def part_b(browser):
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(WALLET)
    page.click("#fallback summary")
    page.fill("#passphrase", PASS)
    page.fill("#passphrase2", PASS + "!")
    page.click("#btn-passphrase")
    expect(page.locator("#toast")).to_contain_text("don't match")
    page.fill("#passphrase2", PASS)
    page.click("#btn-passphrase")
    expect(page.locator("#step-1-done")).to_contain_text("passphrase")
    get_test_id(page, f"Sam Nineteen {TAG}", 19)
    # After a reload the wallet asks for the passphrase inside step 3.
    page.reload()
    expect(page.locator("#issue-pass")).to_be_visible()
    page.fill("#issue-pass", PASS)
    page.click("#btn-issue")
    expect(page.locator("#credential-view")).to_be_visible(timeout=ISSUE_TIMEOUT)
    expect(page.locator("#cred-flags .flag.no")).to_have_text("21+")

    # Join the 18+ forum through the popup.
    popup = join(page, FORUM, f"sam{TAG}_one")
    expect(popup.locator("#req-site")).to_have_text(FORUM)
    shot(popup, "b1-consent-popup")
    popup.fill("#pass", PASS)
    popup.click("#approve")
    expect(page.locator("#status")).to_contain_text(f"Welcome, @sam{TAG}_one", timeout=15000)
    shot(page, "b2-forum-joined")
    page.wait_for_load_state("load")
    expect(page.locator(".who")).to_contain_text(f"@sam{TAG}_one", timeout=10000)
    page.fill("#post-text", "First post, verified with a zero-knowledge proof.")
    page.click("#post-form button")
    expect(page.locator(".post").first).to_contain_text("zero-knowledge")
    print("  ✓ B: joined the 18+ forum via the wallet popup and posted")

    # Wrong passphrase is refused inside the popup.
    page.click("#logout")
    page.wait_for_timeout(500)
    popup = join(page, FORUM, f"sam{TAG}_two")
    popup.fill("#pass", "wrong passphrase!!")
    popup.click("#approve")
    expect(popup.locator("#unlock-error")).to_contain_text("Could not unlock")
    popup.fill("#pass", PASS)
    popup.click("#approve")
    expect(page.locator("#status")).to_contain_text(f"Welcome, @sam{TAG}_two", timeout=15000)
    print("  ✓ B: wrong passphrase refused, correct one accepted")

    # The 21+ club: the wallet refuses because the credential says over 21: no.
    popup = join(page, CELLAR, f"sam{TAG}_cellar")
    expect(popup.locator("#not-eligible")).to_be_visible()
    expect(popup.locator("#approve")).to_be_disabled()
    shot(popup, "b3-not-eligible")
    popup.click("#deny")
    expect(page.locator("#status")).to_contain_text("21 or older", timeout=10000)
    shot(page, "b4-cellar-refused")
    print("  ✓ B: 19-year-old is refused by the 21+ club inside the wallet")

    # Denying in the popup is reported to the site.
    page.goto(FORUM)
    page.click("#logout") if page.locator("#logout").count() else None
    page.wait_for_timeout(300)
    popup = join(page, FORUM, f"sam{TAG}_three")
    popup.click("#deny")
    expect(page.locator("#status")).to_contain_text("declined", timeout=10000)
    print("  ✓ B: denying in the wallet is reported to the site")

    page.goto(FORUM + "/privacy")
    expect(page.locator("table").first).to_contain_text(f"@sam{TAG}_one")
    shot(page, "b5-privacy-page")
    page.goto(WALLET)
    expect(page.locator("#history")).to_contain_text(urlparse(FORUM).netloc)
    shot(page, "b6-wallet-history")
    print("  ✓ B: privacy page lists only username + pseudonym; wallet history records the proofs")
    ctx.close()


def launch(p):
    path = os.environ.get("CHROME_PATH") or shutil.which("google-chrome") or shutil.which("chromium")
    if path:
        return p.chromium.launch(executable_path=path, headless=not HEADED)
    for channel in ("chrome", "msedge"):
        try:
            return p.chromium.launch(channel=channel, headless=not HEADED)
        except Exception:
            pass
    return p.chromium.launch(headless=not HEADED)  # needs `playwright install chromium`


with sync_playwright() as p:
    browser = launch(p)
    print("Browser test")
    part_a(browser)
    part_b(browser)
    browser.close()
    print("All browser checks passed.")
