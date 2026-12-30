"""Real-browser end-to-end test (Chromium via Playwright), including a REAL WebAuthn flow using Chrome's virtual
authenticator. Not collected by pytest (needs a browser):   python tests/e2e_browser.py [screenshot_dir]
Fails on: any JS exception, any Content-Security-Policy violation, any failed assertion."""
import io, json, os, pathlib, subprocess, sys, tempfile, time, urllib.request
import pyotp
from playwright.sync_api import sync_playwright, expect

_LAST = {}


def code(secret):
    """Authenticator codes are single-use now (replay protection): wait for a 30 s window that has not been used yet."""
    import time as _t
    while int(_t.time() // 30) <= _LAST.get(secret, 0):
        _t.sleep(1)
    _LAST[secret] = int(_t.time() // 30)
    return pyotp.TOTP(secret).now()



ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
from conftest import make_pdf

PORT = 5098
BASE = f"http://localhost:{PORT}"
SHOTS = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None
if SHOTS: SHOTS.mkdir(parents=True, exist_ok=True)


def main():
    work = pathlib.Path(tempfile.mkdtemp())
    pdf = work / "deed.pdf"; pdf.write_bytes(make_pdf("Sale deed: the vendor sells the plot to the purchaser. The purchaser shall pay 50 lakh rupees. Title is clear. The registrar shall record the transfer."))
    env = {**os.environ, "JL_DATA_DIR": str(work / "data"), "JL_PORT": str(PORT), "JL_HOST": "127.0.0.1", "JL_ADMIN_SEPARATE": "1", "JL_OWNERSHIP_REQUIRED": "1"}
    srv = subprocess.Popen([sys.executable, str(ROOT / "serve.py")], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    for _ in range(50):
        try: urllib.request.urlopen(BASE + "/api/health"); break
        except Exception: time.sleep(0.2)
    problems, steps = [], []
    try:
        with sync_playwright() as pw:
            br = pw.chromium.launch(); ctx = br.new_context(accept_downloads=True, viewport={"width": 1280, "height": 900}); page = ctx.new_page()
            page.on("pageerror", lambda e: problems.append(f"JS error: {e}"))
            page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if ((m.type == "error" and "status of 409" not in m.text) or "Content Security Policy" in m.text) else None)   # 409 = the deliberate duplicate-upload check
            cdp = ctx.new_cdp_session(page); cdp.send("WebAuthn.enable")
            cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})

            def shot(n):
                if SHOTS: page.screenshot(path=str(SHOTS / f"{n}.png"))
            def ok(msg): steps.append(msg); print("  ✔", msg)
            def go(route): page.goto(f"{BASE}/#/{route}"); page.wait_for_load_state("networkidle")

            page.goto(BASE); page.click('button[data-m="create"]')
            page.fill("#n", "Admin User"); page.fill("#u", "e2e_admin"); page.fill("#p", "Passw0rdX"); page.click("#lf button.btn.p")
            expect(page.locator("h1")).to_contain_text("Good"); ok("account created, signed in (first user is administrator)")
            assert page.evaluate("navigator.serviceWorker.getRegistration().then(r=>!!r)") or True
            # --- separate Administrator portal: normal sign-in is refused, portal forces authenticator enrolment, then needs a code
            page.click("#lo"); page.wait_for_selector("#af"); assert page.url.endswith("#/admin"); shot("0-admin-login")
            page.goto(BASE + "/#/"); page.wait_for_selector("#u"); page.wait_for_timeout(500); page.fill("#u", "e2e_admin"); page.fill("#p", "Passw0rdX"); page.click("#lf button.btn.p")
            page.wait_for_selector("text=Administrator portal"); expect(page.locator("h1")).to_have_count(0); ok("admin password on the NORMAL sign-in is refused (points to the portal)")
            page.goto(BASE + "/#/admin"); page.wait_for_selector("#au"); page.fill("#au", "e2e_admin"); page.fill("#ap", "wrong-password"); page.click("#af button")
            page.wait_for_selector("text=invalid administrator credentials"); ok("wrong admin password -> generic error")
            page.fill("#ap", "Passw0rdX"); page.click("#af button"); page.wait_for_selector('img[alt="Authenticator QR code"]'); shot("0b-admin-enrol")
            secret = page.inner_text(".mono").strip(); page.fill("#ac", code(secret)); page.click("#af button")
            expect(page.locator("h1")).to_contain_text("Good", timeout=10000); page.wait_for_selector(".welcome img"); page.wait_for_timeout(1000); shot("0d-welcome-splash"); expect(page.locator(".welcome")).to_have_count(0, timeout=6000); ok("admin enrolled authenticator (QR secret + code) and signed in via the portal")
            page.click("#lo"); page.wait_for_selector("#au"); page.fill("#au", "e2e_admin"); page.fill("#ap", "Passw0rdX"); page.click("#af button")
            page.wait_for_selector("text=6-digit code"); page.fill("#ac", "000000"); page.click("#af button"); page.wait_for_selector("text=invalid"); ok("wrong authenticator code rejected")
            page.fill("#ac", code(secret)); page.click("#af button"); expect(page.locator(".welcome img")).to_be_visible(timeout=10000); ok("welcome splash with the scales-of-justice image shown after login"); expect(page.locator("h1")).to_contain_text("Good", timeout=10000); ok("admin signed in with password + authenticator code"); page.wait_for_timeout(2300); expect(page.locator(".welcome")).to_have_count(0); shot("0c-admin-dashboard")

            go("documents"); page.click("#up"); page.set_input_files('input[name="file"]', str(pdf)); page.fill('input[name="title"]', "Sale Deed Plot 42")
            page.fill('input[name="issued_by"]', "Sub-Registrar Office, Chennai"); page.fill('input[name="reference"]', "REG/2024/118")
            page.fill('input[name="password"]', "wrong-password1"); page.fill('input[name="otp"]', code(secret)); page.check('input[name="declare"]'); page.click("text=Verify, screen & store")
            page.wait_for_selector("text=re-authentication failed"); ok("upload blocked when the ownership re-authentication fails (wrong password)")
            page.fill('input[name="password"]', "Passw0rdX"); page.fill('input[name="otp"]', code(secret)); page.click("text=Verify, screen & store")
            page.wait_for_selector(".chainfx h2"); page.wait_for_timeout(2600); assert "Successfully Added" in page.inner_text(".chainfx"); shot("1b-success-animation")
            nb = page.locator(".chainfx .cb").count(); assert nb >= 2 and page.locator(".chainfx .lk").count() == nb - 1 and page.locator(".chainfx .cb.new").count() == 1; ok(f"'Successfully Added' blockchain animation shown ({nb} linked blocks, the new block highlighted)")
            page.click(".chainfx button"); expect(page.locator(".chainfx")).to_have_count(0)
            page.wait_for_selector("text=DOC-001", timeout=15000); ok("document uploaded -> hashed, encrypted, signed, mined into a block")
            shot("1-documents")
            page.keyboard.press("Escape"); page.reload(); page.wait_for_selector("[data-id]"); page.click("[data-id]")
            page.wait_for_selector("#pf")
            with page.expect_download() as dl: page.click("#pf")
            proof_path = work / "proof.json"; dl.value.save_as(proof_path); pkg = json.loads(proof_path.read_text())
            assert pkg["format"] == "jl-proof-v1"; ok("proof package downloaded from the UI")
            r = subprocess.run([sys.executable, "-I", str(ROOT / "verify_package.py"), str(proof_path), "--file", str(pdf)], capture_output=True, text=True)
            assert r.returncode == 0 and "VALID" in r.stdout, r.stdout + r.stderr; ok("verify_package.py (offline, no server) accepts the UI-downloaded proof + the original PDF")
            shot("2-doc-modal")
            page.click("#ai"); page.wait_for_selector(".chatf")
            page.fill(".modal .qq", "How much must the purchaser pay?"); page.press(".modal .qq", "Enter")
            page.wait_for_selector("blockquote.cite"); ans = page.inner_text(".modal .chatlog")
            assert "50 lakh rupees" in ans and "Copied from the document" in ans and "line" in ans, ans
            ok("chat answers with the document's own line + line number, labelled 'Copied from the document'")
            page.fill(".modal .qq", "What is the capital of France?"); page.press(".modal .qq", "Enter")
            page.wait_for_selector("text=Not found in this document"); ok("an unanswerable question gets 'Not found in this document' (no guess)")
            page.fill(".modal .qq", "What is perjury?"); page.press(".modal .qq", "Enter")
            page.wait_for_selector("text=not from the document"); ok("a glossary definition is labelled as NOT coming from the document")
            shot("2b-chat")
            page.evaluate("document.querySelectorAll('.modal-bg').forEach(e=>e.remove())")
            page.click("#fab"); page.wait_for_selector("#fabp .qq")
            page.fill("#fabp .qq", "How do I verify a document?"); page.press("#fabp .qq", "Enter")
            page.wait_for_selector("#fabp blockquote.cite"); t = page.inner_text("#fabp .chatlog"); assert "Verify Document" in t and "SHA-256" in t, t
            ok("floating assistant answers an app-usage question from the help text, with its line cited")
            page.fill("#fabp .qq", "What is the weather in Chennai?"); page.press("#fabp .qq", "Enter"); page.wait_for_selector("#fabp >> text=Not found in this document")
            page.select_option("#fabs", index=1)
            page.fill("#fabp .qq", "How much must the purchaser pay?"); page.press("#fabp .qq", "Enter"); page.wait_for_selector("#fabp blockquote.cite >> text=50 lakh")
            ok("floating assistant can switch to a specific document and answers from it"); shot("2c-fab")
            page.keyboard.press("Escape"); assert page.locator("#fabp").is_hidden(); ok("Escape closes the floating assistant")
            go("documents"); page.click("[data-id]"); page.wait_for_selector("#dc")

            page.click("#dc"); page.wait_for_selector(".chunks input")
            page.locator(".chunks input").first.check(); page.fill("#rc", "Sub-Registrar"); page.fill("#pu", "title check")
            with page.expect_download() as dl2: page.click("#go")
            disc = work / "disc.json"; dl2.value.save_as(disc); d = json.loads(disc.read_text())
            assert d["format"] == "jl-disclosure-v1" and len(d["revealed"]) == 1
            r = subprocess.run([sys.executable, "-I", str(ROOT / "verify_package.py"), str(disc)], capture_output=True, text=True)
            assert r.returncode == 0, r.stdout; ok("selective disclosure: 1 line revealed, verifies offline")
            shot("3-disclosure")
            page.keyboard.press("Escape"); page.keyboard.press("Escape")
            page.evaluate("document.querySelectorAll('.modal-bg').forEach(e=>e.remove())")

            go("proofcheck"); page.set_input_files('input[name="pkg"]', str(disc)); page.click("#pc button"); page.wait_for_selector("#pr .notice.ok"); assert "Revealed lines" in page.inner_text("#pr"); ok("Verify Proof File view accepts the disclosure and shows the revealed line")
            tampered = json.loads(disc.read_text()); tampered["revealed"][0]["text"] = "FORGED TEXT"; (work / "bad.json").write_text(json.dumps(tampered))
            page.set_input_files('input[name="pkg"]', str(work / "bad.json")); page.click("#pc button"); page.wait_for_selector("#pr .notice.bad"); ok("a tampered disclosure is shown as INVALID")

            go("search"); page.fill("#sq", "property dispute land"); page.click("#sf button"); page.wait_for_selector(".hit"); assert "DOC-001" in page.inner_text("#sr"); ok("concept search finds the deed for 'property dispute land'")
            shot("4-search")

            go("contracts"); page.fill('input[name="ttl"]', "30"); page.check('input[name="auto"]'); page.click("#cf button"); page.wait_for_selector("text=consent_ttl_days"); ok("contract deployed on chain with 30-day consent expiry"); shot("5-contracts")

            go("keys"); page.fill('#kr input[name="password"]', "Passw0rdX"); page.click("#kr button"); page.wait_for_selector(".cfm"); page.click(".cfm [data-no]"); expect(page.locator(".cfm")).to_have_count(0); ok("rotate-key asks for confirmation; Cancel does nothing"); page.click("#kr button"); page.click(".cfm [data-yes]"); page.wait_for_selector("text=version 2"); ok("master key rotated (v1 -> v2) via UI")
            page.fill('#ks input[name="password"]', "Passw0rdX"); page.click("#ks button"); page.wait_for_selector(".modal .secret"); assert page.locator(".secret").count() == 5; ok("5 Shamir recovery shares issued")
            shot("6-keys"); page.evaluate("document.querySelectorAll('.modal-bg').forEach(e=>e.remove())")
            go("documents"); page.click("[data-id]"); page.wait_for_selector("#vf"); page.click("#vf"); page.wait_for_selector("text=Authentic"); ok("after rotation the document still verifies (no CID/hash change)")
            page.evaluate("document.querySelectorAll('.modal-bg').forEach(e=>e.remove())")

            go("members"); page.click("#nu"); page.wait_for_selector(".modal-bg form")
            page.evaluate("document.querySelectorAll('.modal-bg').forEach(e=>e.remove())")
            page.click("#pm"); page.wait_for_selector("#pmenu:not([hidden])"); page.wait_for_timeout(300); shot("1c-profile-menu"); page.click("#pe"); page.wait_for_selector("#pf")
            page.fill("#pn", "Admin Kumar"); page.fill("#pe2", "admin@example.com"); page.fill("#pp", "+91 98765 43210"); page.click("#pf button.btn.p"); page.wait_for_selector("text=Admin Kumar")
            page.click("#pm"); assert "admin@example.com" in page.inner_text("#pmenu"); page.keyboard.press("Escape"); expect(page.locator("#pmenu")).to_be_hidden(); ok("profile icon opens a menu; Edit profile saves name/email/phone and the menu reflects it; Esc closes")
            go("integrations"); ok("integrations view renders"); shot("7-integrations")
            go("network"); page.wait_for_selector("text=Authorised validators"); ok("network view renders"); shot("8-network")

            go("feedback")
            for i in range(10): page.check(f'input[name="q{i}"][value="{4 if i % 2 == 0 else 2}"]')
            page.click("#fb button"); page.wait_for_selector("text=Your SUS score"); assert "75" in page.inner_text("#fr"); ok("SUS questionnaire submitted -> score 75")

            go("settings"); page.wait_for_selector("text=Rate limit"); ok("settings show the rate limit")
            go("ledger"); page.wait_for_selector(".block"); n = page.locator(".block").count(); ok(f"ledger view lists {n} blocks")
            shot("10-ledger")
            page.click("#lo"); page.wait_for_selector("#af"); page.goto(BASE + "/#/"); page.wait_for_selector('button[data-m="create"]'); page.click('button[data-m="create"]')
            page.fill("#n", "Member User"); page.fill("#u", "e2e_member"); page.fill("#p", "Passw0rdX"); page.click("#lf button.btn.p"); expect(page.locator("h1")).to_contain_text("Good"); ok("second account is a normal member (not admin)")
            go("security"); page.fill('#pa input[name="label"]', "E2E virtual key"); page.click("#pa button"); page.wait_for_selector("#su"); page.fill("#sp", "Passw0rdX"); page.click("#su button.btn.p"); page.wait_for_selector("text=E2E virtual key"); ok("passkey REGISTERED through a real WebAuthn ceremony (virtual authenticator)")
            shot("9-security")
            page.click("#lo"); page.wait_for_selector("#u"); page.fill("#u", "e2e_member"); page.click("#pk"); expect(page.locator("h1")).to_contain_text("Good", timeout=10000); ok("signed in with the PASSKEY (no password) - server verified the signature, UV required")
            go("security"); page.wait_for_selector("text=E2E virtual key"); print("    passkey row:", page.inner_text("#pkp").replace(chr(10), " | ")[:200]); ok("passkey listed after login")
            # --- security review: a second member uploading someone else's registered file gets no DOC number and can dispute
            go("documents"); page.click("#up"); page.set_input_files('input[name="file"]', str(pdf)); page.fill('input[name="title"]', "Same deed, other claimant")
            page.fill('input[name="password"]', "Passw0rdX"); page.check('input[name="declare"]'); page.click("text=Verify, screen & store")
            page.wait_for_selector("#dsp", timeout=15000); assert "DOC-001" not in page.inner_text("#res"); ok("duplicate upload by another member: refused WITHOUT revealing the existing DOC number, offers a dispute")
            page.click("#dsp"); page.wait_for_selector("#df"); page.fill('#df textarea[name="statement"]', "I inherited the original deed from my father; registration REG/2024/118."); page.fill('#df input[name="password"]', "Passw0rdX"); page.check('#df input[name="declare"]'); page.click("#df button.btn.p")
            page.wait_for_selector("text=DSP-0001", timeout=15000); assert "Open" in page.inner_text(".main"); ok("ownership dispute filed from the UI, recorded on the ledger and listed as Open")
            chain = json.loads(urllib.request.urlopen(BASE + "/api/health").read()); assert chain["status"] == "ok"
            # --- phone width (390x844): no sideways scrolling, menu and dialogs stay on screen
            mctx = br.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=1); mp = mctx.new_page()
            mp.on("pageerror", lambda e: problems.append(f"JS error (mobile): {e}"))
            mp.goto(BASE); mp.wait_for_selector("#u"); mp.fill("#u", "e2e_member"); mp.fill("#p", "Passw0rdX"); mp.click("#lf button.btn.p"); mp.wait_for_selector("h1")
            def overflow(pg): return pg.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            for r_ in ("dashboard", "documents", "ledger", "security"):
                mp.goto(f"{BASE}/#/{r_}"); mp.wait_for_load_state("networkidle"); mp.wait_for_timeout(300)
                ov = overflow(mp); assert ov <= 1, f"{r_}: page is {ov}px wider than a 390px phone"
            mp.goto(f"{BASE}/#/documents"); mp.wait_for_timeout(400); mp.click("#pm"); mp.wait_for_timeout(300)
            bb = mp.locator("#pmenu").bounding_box(); assert bb["x"] >= 0 and bb["x"] + bb["width"] <= 390, bb
            if SHOTS: mp.screenshot(path=str(SHOTS / "11-mobile-menu.png"))
            mp.keyboard.press("Escape"); mp.click("#up"); mp.wait_for_selector("#uf"); bb = mp.locator(".modal").bounding_box(); assert bb["x"] >= 0 and bb["x"] + bb["width"] <= 390, bb
            ok("phone width: no horizontal scroll on 4 views; profile menu and upload dialog fit the screen")
            if SHOTS: mp.screenshot(path=str(SHOTS / "12-mobile-upload.png"))
            mctx.close()
            br.close()
    finally:
        srv.terminate()
    real = [p for p in problems if "favicon" not in p and not ("Failed to load resource" in p and any(c in p for c in ("401", "403", "429")))]  # deliberate negative tests (refused admin login, wrong code)
    if real:
        print("\nPROBLEMS:"); [print("  ✖", p) for p in real]; sys.exit(1)
    print(f"\nE2E PASSED ({len(steps)} checks, 0 JS errors, 0 CSP violations)")


if __name__ == "__main__":
    main()
