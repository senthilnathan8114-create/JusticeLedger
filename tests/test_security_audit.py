"""Regression tests for the security audit. Each test names the vulnerability it pins down."""
import io, os, stat
import pytest
from conftest import make_pdf, add_org


def did(d):
    return int(d["doc_no"].split("-")[1])


def two_members(api):
    api.reg("mallory", "Mallory Three")
    return api


# ------------------------------------------------------------------ A. object-level access control (BOLA / IDOR)
def test_member_cannot_read_or_list_other_members_documents(api):
    two_members(api)
    d = api.upload("advocate", make_pdf("Advocate private deed. Plot 7"), title="Private deed").json
    assert api.get("mallory", "/api/documents").json == []
    assert api.get("mallory", f"/api/documents/{did(d)}").status_code == 404      # same answer as "does not exist"
    assert api.get("mallory", f"/api/documents/{did(d)}/download").status_code in (403, 404)
    assert api.get("mallory", f"/api/documents/{did(d)}/versions").status_code in (403, 404)
    assert len(api.get("advocate", "/api/documents").json) == 1
    assert len(api.get("admin1", "/api/documents").json) == 1              # administrators keep oversight


def test_member_cannot_add_version_to_someone_elses_document(api):
    two_members(api)
    d = api.upload("advocate", make_pdf("Original. Plot 7"), title="Deed").json
    r = api.upload("mallory", make_pdf("Forged. Plot 9"), url=f"/api/documents/{did(d)}/versions", title="x")
    assert r.status_code == 404


def test_cases_hearings_evidence_are_scoped(api):
    two_members(api)
    api.post("advocate", "/api/cases", json={"title": "Advocate's case"})
    assert api.get("mallory", "/api/cases").json == []
    assert api.get("mallory", "/api/cases/1").status_code == 404
    assert api.patch("mallory", "/api/cases/1", json={"title": "pwned"}).status_code == 404
    assert api.post("mallory", "/api/hearings", json={"case_id": 1, "title": "h", "hearing_date": "2030-01-01"}).status_code == 400
    assert api.upload("mallory", make_pdf("x. y"), url="/api/documents", case_id="1").status_code == 404   # cannot attach to a foreign case
    api.post("advocate", "/api/hearings", json={"case_id": 1, "title": "Hearing", "hearing_date": "2030-01-01"})
    assert api.get("mallory", "/api/hearings").json == []
    # evidence
    ev = api.post("advocate", "/api/evidence", data={"name": "CCTV", "key": "SecretKey1"}, content_type="multipart/form-data").json
    assert api.get("mallory", "/api/evidence").json == []
    assert api.post("mallory", f"/api/evidence/{ev['id']}/access", json={"key": "SecretKey1"}).status_code == 404
    assert api.get("mallory", f"/api/evidence/{ev['id']}/custody").status_code == 404
    # institutional roles still see every case (their job), but a case editor must be the creator or an administrator
    add_org(api, "court1", "court")
    assert len(api.get("court1", "/api/cases").json) == 1
    assert api.patch("court1", "/api/cases/1", json={"title": "x"}).status_code in (403, 404)
    assert api.patch("advocate", "/api/cases/1", json={"title": "Renamed"}).status_code == 200


def test_dashboard_reports_and_csv_are_scoped(api):
    two_members(api)
    api.upload("advocate", make_pdf("Advocate private deed. Plot 7"), title="Secret title ZZZ")
    api.post("advocate", "/api/cases", json={"title": "Secret case ZZZ"})
    assert api.get("mallory", "/api/dashboard").json["documents"] == 0
    assert api.get("mallory", "/api/dashboard").json["cases"] == 0
    for url in ("/api/reports/documents.csv", "/api/reports/cases.csv"):
        r = api.get("mallory", url)
        assert r.status_code == 200 and b"ZZZ" not in r.data, url
    assert b"ZZZ" in api.get("advocate", "/api/reports/documents.csv").data
    assert api.get("mallory", "/api/search?q=ZZZ").json["results"] == []
    assert len(api.get("advocate", "/api/search?q=ZZZ").json["results"]) >= 2          # their own document and case


def test_consent_list_is_scoped_and_grant_hides_existence(api):
    two_members(api)
    d = api.upload("advocate", make_pdf("Deed. Plot 7"), title="Deed").json
    assert api.post("mallory", f"/api/documents/{did(d)}/consents", json={"org_role": "court"}).status_code == 404
    assert api.post("advocate", f"/api/documents/{did(d)}/consents", json={"org_role": "court"}).status_code in (200, 201)
    assert api.get("mallory", "/api/consents").json == []
    assert len(api.get("advocate", "/api/consents").json) == 1


def test_feedback_comments_are_admin_only(api):
    api.post("advocate", "/api/feedback", json={"answers": [3] * 10, "comments": "private words"})
    assert api.get("advocate", "/api/feedback/summary").status_code == 403
    assert api.get("admin1", "/api/feedback/summary").status_code == 200


def test_chain_explorer_redacts_other_peoples_filenames(api):
    api.upload("advocate", make_pdf("Deed. Plot 7"), name="divorce_petition_ramesh.pdf", title="x")
    api.reg("mallory", "Mallory Three")
    other = api.get("mallory", "/api/chain?limit=100").get_data(as_text=True)
    assert "divorce_petition_ramesh" not in other and "advocate" not in other.replace('"actor": "(hidden)"', "")
    assert "divorce_petition_ramesh" in api.get("admin1", "/api/chain?limit=100").get_data(as_text=True)


def test_negative_limit_cannot_dump_the_whole_chain(api):
    assert api.get("advocate", "/api/chain?limit=-1").status_code == 400
    assert api.get("advocate", "/api/chain?limit=abc").status_code == 400
    assert api.get("advocate", "/api/chain?offset=-5").status_code == 400
    assert api.get("admin1", "/api/activity?limit=-1").status_code == 400


def test_public_verify_does_not_leak_titles(api):
    d = api.upload("advocate", make_pdf("Deed. Plot 7"), title="Highly personal title").json
    r = api.vget(f"/api/verify/{d['doc_no']}")
    assert r.status_code == 200 and "Highly personal title" not in r.get_data(as_text=True)
    assert "doc_no" not in r.json and "DOC-" not in r.get_data(as_text=True)         # not even the internal number


def test_public_verify_cannot_be_enumerated(api):
    from app.db import connect
    api.reg("mallory", "Mallory Three")
    d = api.upload("advocate", make_pdf("Deed. Plot 7"), title="t").json
    for n in range(1, 6):                                                    # walking DOC-001.. anonymously finds nothing
        assert api.c.get(f"/api/verify/DOC-{n:03d}").status_code == 404
    assert api.get("mallory", f"/api/verify/{d['doc_no']}").status_code == 404   # a signed-in stranger gets the same answer
    assert api.get("advocate", f"/api/verify/{d['doc_no']}").json["doc_no"] == d["doc_no"]       # the owner may use the number
    assert api.get("admin1", f"/api/verify/{d['doc_no']}").status_code == 200
    ref = connect(api.c.application.config["JL"].DB_PATH).execute("SELECT public_ref FROM documents").fetchone()["public_ref"]
    assert len(ref) == 20 and api.c.get(f"/api/verify/{ref}").status_code == 200          # the QR reference works for anyone holding it
    assert api.c.get("/api/documents/1/qr").status_code == 401                            # and the QR cannot be harvested by id
    assert api.get("mallory", "/api/documents/1/qr").status_code == 404


def test_anonymous_cannot_trigger_peer_lookups(api, monkeypatch):
    d = api.upload("advocate", make_pdf("Deed. Plot 7"), title="t").json
    called = []
    from app import network
    monkeypatch.setattr(network.Net, "lookup_sha", lambda self, sha: called.append(sha) or [])
    api.vget(f"/api/verify/{d['doc_no']}?network=1")                 # anonymous, by public reference
    assert called == []                                               # anonymous callers never cause outbound requests
    api.get("advocate", f"/api/verify/{d['doc_no']}?network=1")
    assert called


# ------------------------------------------------------------------ B. uploads
@pytest.mark.parametrize("name", ["shell.php", "x.html", "x.svg", "run.exe", "noext", "a.js"])
def test_dangerous_upload_types_rejected(api, name):
    assert api.upload("advocate", make_pdf("Deed. Plot 7"), name=name).status_code == 415
    assert api.get("advocate", "/api/documents").json == []                 # and no half-created shell record is left behind


def test_filename_is_sanitised_and_download_is_attachment(api):
    d = api.upload("advocate", make_pdf("Deed. Plot 7"), name="../../etc/passwd\\evil.pdf", title="t").json
    r = api.get("advocate", f"/api/documents/{did(d)}/download")
    assert r.status_code == 200 and r.headers["Content-Disposition"].startswith("attachment")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "/" not in r.headers["Content-Disposition"].split("filename=")[-1]


def test_evidence_upload_allowlist(api):
    r = api.post("advocate", "/api/evidence", data={"name": "n", "key": "SecretKey1", "file": (io.BytesIO(b"<script>"), "x.html")},
                 content_type="multipart/form-data")
    assert r.status_code == 415


# ------------------------------------------------------------------ C. evidence keys / hashing
def test_evidence_keys_use_scrypt_and_legacy_hashes_upgrade(api):
    from app.db import connect
    from app.blockchain import sha256_hex
    ev = api.post("advocate", "/api/evidence", data={"name": "n", "key": "SecretKey1"}, content_type="multipart/form-data").json
    db = connect(api.c.application.config["JL"].DB_PATH)
    row = db.execute("SELECT key_salt,key_hash FROM evidence WHERE id=?", (ev["id"],)).fetchone()
    assert row["key_hash"].startswith("scrypt$")
    db.execute("UPDATE evidence SET key_hash=? WHERE id=?", (sha256_hex((row["key_salt"] + "SecretKey1").encode()), ev["id"])); db.commit()
    assert api.post("advocate", f"/api/evidence/{ev['id']}/access", json={"key": "SecretKey1"}).status_code == 200
    assert db.execute("SELECT key_hash FROM evidence WHERE id=?", (ev["id"],)).fetchone()["key_hash"].startswith("scrypt$")


# ------------------------------------------------------------------ D. headers, errors, debug, files
def test_security_headers_and_no_debug(api):
    r = api.c.get("/")
    h = r.headers
    assert "default-src" in h["Content-Security-Policy"] and "'unsafe-inline'" not in h["Content-Security-Policy"].split("script-src")[1].split(";")[0]
    assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY" and h["Referrer-Policy"] == "no-referrer"
    assert api.c.get("/api/health").headers["Cache-Control"].startswith("no-store")
    assert api.c.application.debug is False


def test_errors_do_not_leak_internals(api):
    r = api.c.post("/api/auth/login", data="not json", content_type="application/json")
    assert r.status_code in (400, 401) and "Traceback" not in r.get_data(as_text=True)
    assert api.c.get("/api/nope").status_code == 404
    assert api.c.delete("/api/health").status_code == 405
    assert "Traceback" not in api.c.post("/api/cases", headers=api.h("advocate"), json=["list"]).get_data(as_text=True)


def test_private_files_are_not_world_readable(api):
    cfg = api.c.application.config["JL"]
    for p in cfg.DATA_DIR.rglob("*"):
        if p.is_file() and p.suffix in (".pem", ".key", ".code") or p.name in ("secret.key", "session.key"):
            assert stat.S_IMODE(p.stat().st_mode) & 0o077 == 0, p
    assert stat.S_IMODE(cfg.DATA_DIR.stat().st_mode) & 0o077 == 0


def test_static_folder_serves_no_notes_or_secrets(api):
    for path in ("/img/README.txt", "/../app/config.py", "/%2e%2e/app/config.py", "/.env", "/requirements.txt"):
        assert api.c.get(path).status_code in (404, 400)


# ------------------------------------------------------------------ E. SSRF
def test_webhook_and_peer_urls_cannot_target_metadata_services(api):
    assert api.post("admin1", "/api/interop/webhooks", json={"url": "http://169.254.169.254/latest"}).status_code == 400
    assert api.post("admin1", "/api/interop/webhooks", json={"url": "file:///etc/passwd"}).status_code == 400
    from app.interop import http_post
    with pytest.raises(ValueError):
        http_post("http://169.254.169.254/x", {}, b"{}")
    from app.network import http_transport
    assert http_transport("http://169.254.169.254", "GET", "/api/node/info", {}, None)[0] == 0


def test_redirects_are_not_followed():
    from app.interop import NO_REDIRECT_OPENER
    import urllib.request
    h = [x for x in NO_REDIRECT_OPENER.handlers if x.__class__.__name__ == "_NoRedirect"][0]
    assert h.redirect_request(urllib.request.Request("http://a"), None, 302, "", {}, "http://169.254.169.254") is None


# ------------------------------------------------------------------ F. input handling
@pytest.mark.parametrize("payload", [None, [], "str", 5])
def test_non_object_json_bodies_are_rejected_cleanly(api, payload):
    for url in ("/api/cases", "/api/auth/login", "/api/hearings"):
        r = api.c.post(url, headers=api.h("advocate"), json=payload)
        assert r.status_code in (400, 401, 403, 415) and "Traceback" not in r.get_data(as_text=True)


def test_over_long_and_script_input_is_bounded(api):
    assert api.post("advocate", "/api/cases", json={"title": "x" * 5000}).status_code == 400
    r = api.post("advocate", "/api/cases", json={"title": "<img src=x onerror=alert(1)>"})
    assert r.status_code == 201                                           # stored verbatim, escaped on output by the UI (esc())
    assert api.post("advocate", "/api/cases", json={"title": "ok", "status": "Hacked"}).status_code == 400


def test_csv_export_neutralises_formula_injection(api):
    api.post("advocate", "/api/cases", json={"title": "=HYPERLINK(\"http://evil\",\"x\")"})
    csv_text = api.get("advocate", "/api/reports/cases.csv").get_data(as_text=True)
    assert "'=HYPERLINK" in csv_text and ",=HYPERLINK" not in csv_text


# ------------------------------------------------------------------ G. every route is authenticated unless it is deliberately public
PUBLIC = {  # (method, rule) pairs that are public ON PURPOSE: sign-in, public verification, node-to-node (signed), health, static
    "/api/health", "/api/branding", "/api/auth/register", "/api/auth/login", "/api/auth/otp/verify", "/api/admin/login",
    "/api/admin/otp/setup", "/api/admin/otp/enable", "/api/admin/otp/verify", "/api/auth/webauthn/login/options",
    "/api/auth/webauthn/login/verify", "/api/verify/<doc_no>", "/api/verify/upload", "/api/chain/head", "/api/node/info",
    "/api/documents/<int:did>/qr", "/api/verify/package", "/api/verify/disclosure", "/api/feedback/questions",
}


def test_every_api_route_requires_authentication_unless_listed_public(api):
    app = api.c.application
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.rule in PUBLIC:
            continue
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            url = rule.rule
            for arg in rule.arguments:
                url = url.replace(f"<int:{arg}>", "1").replace(f"<{arg}>", "x")
            r = api.c.open(url, method=method, json={} if method != "GET" else None)
            assert r.status_code in (401, 403), f"{method} {rule.rule} answered {r.status_code} to an anonymous caller"


def test_no_cors_headers_so_other_websites_cannot_call_the_api(api):
    r = api.c.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in r.headers
    p = api.c.options("/api/cases", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "Access-Control-Allow-Origin" not in p.headers


def test_cross_site_state_change_is_refused(api):
    r = api.c.post("/api/cases", headers={**api.h("advocate"), "Origin": "https://evil.example"}, json={"title": "csrf"})
    assert r.status_code in (400, 403)
    assert api.get("advocate", "/api/cases").json == []


# ------------------------------------------------------------------ H. second review
def test_spoofed_forwarded_for_cannot_bypass_rate_limit(api, monkeypatch):
    monkeypatch.setenv("JL_TRUST_PROXY", "1")
    codes = set()
    for i in range(200):                      # the attacker invents a new leftmost address every time; the proxy appends the real one
        r = api.c.post("/api/auth/login", json={"username": "nobody", "password": "x"},
                       headers={"X-Forwarded-For": f"10.0.{i}.1, 203.0.113.9"})
        codes.add(r.status_code)
    assert 429 in codes


def test_first_requests_on_a_new_database_do_not_race_on_genesis(tmp_path, monkeypatch):
    """Deterministic version of the race: request B looked at the chain (empty) just before request A created block 0."""
    from app.db import connect, init_db
    from app.blockchain import Ledger
    path = tmp_path / "t.db"
    init_db(path)
    Ledger(connect(path), difficulty=1)                      # request A wins and creates the genesis block
    real, calls = Ledger.height, []

    def stale_height(self):
        calls.append(1)
        return 0 if len(calls) == 1 else real(self)          # B's first look happened before A's insert
    monkeypatch.setattr(Ledger, "height", stale_height)
    Ledger(connect(path), difficulty=1)                      # used to raise sqlite3.IntegrityError (HTTP 500)
    monkeypatch.undo()
    assert connect(path).execute("SELECT COUNT(*) FROM blocks").fetchone()[0] == 1


def _login(c, user, pw, ip):
    return c.post("/api/auth/login", json={"username": user, "password": pw}, environ_overrides={"REMOTE_ADDR": ip})


def test_attacker_cannot_lock_the_real_owner_out(api):
    api.reg("victim2", "Victim Two")
    for _ in range(12):                                                   # far beyond the per-address limit
        r = _login(api.c, "victim2", "wrong-guess-1", "198.51.100.7")
    assert r.status_code == 429                                          # the attacker's own address is locked
    assert _login(api.c, "victim2", "wrong-guess-1", "198.51.100.7").status_code == 429
    ok_login = _login(api.c, "victim2", "Passw0rdX", "203.0.113.50")      # the owner, from their own address, is unaffected
    assert ok_login.status_code == 200 and "token" in ok_login.json


def test_distributed_guessing_triggers_account_lock_but_known_address_still_works(api):
    api.reg("victim3", "Victim Three")
    assert _login(api.c, "victim3", "Passw0rdX", "203.0.113.50").status_code == 200       # owner's usual address becomes "known"
    for i in range(30):                                                  # many different addresses, a few guesses each
        _login(api.c, "victim3", "wrong-guess-2", f"198.51.100.{i + 1}")
    assert _login(api.c, "victim3", "Passw0rdX", "192.0.2.99").status_code == 429         # new address: locked (guessing in progress)
    assert _login(api.c, "victim3", "Passw0rdX", "203.0.113.50").status_code == 200       # known address: still works


def test_reentering_the_password_does_not_reset_the_code_lockout(api):
    import pyotp
    api.reg("victim4", "Victim Four")
    secret = pyotp.random_base32()
    from app.db import connect
    from app.auth import seal_otp
    db = connect(api.c.application.config["JL"].DB_PATH)
    db.execute("UPDATE users SET otp_secret=?, otp_enabled=1 WHERE username='victim4'", (seal_otp(api.c.application.config["KEYRING"], secret),))
    codes = set()
    for _ in range(8):                                                    # attacker knows the password and alternates: login, guess code
        chal = api.c.post("/api/auth/login", json={"username": "victim4", "password": "Passw0rdX"}).json.get("challenge")
        if not chal:
            codes.add(429); break
        r = api.c.post("/api/auth/otp/verify", json={"challenge": chal, "code": "000000"})
        codes.add(r.status_code)
    assert 429 in codes                                                   # the lockout is reached; the password cannot reset it


# ---------------------------------------------------------------- second review: anonymous endpoint abuse (#8)
def test_public_verify_upload_has_small_cap_and_heavy_bucket(api, monkeypatch):
    from app.hardening import bucket_for
    assert bucket_for("POST", "/api/verify/upload")[0] == "heavy"          # was the lenient 120/min auth bucket
    assert bucket_for("GET", "/api/verify/abc")[0] == "auth"
    monkeypatch.setenv("JL_VERIFY_MAX_MB", "1")
    big = io.BytesIO(b"x" * (2 * 1024 * 1024))
    r = api.c.post("/api/verify/upload", data={"file": (big, "a.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 413
    small = io.BytesIO(b"hello")
    assert api.c.post("/api/verify/upload", data={"file": (small, "a.txt")}, content_type="multipart/form-data").status_code == 200


def test_text_extraction_is_bounded_for_hostile_documents():
    import zipfile
    from app import ai
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:p>a</w:p>" + "A" * (ai.MAX_DOCX_XML + 10))
    assert ai.extract_text(buf.getvalue(), "bomb.docx") == ""
