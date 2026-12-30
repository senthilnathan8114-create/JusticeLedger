import base64, io, time, pyotp, pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from app.blockchain import sha256_hex
from conftest import make_pdf, make_edited_pdf, add_org, otp_code


# ------------------------------------------------------------------ auth
def test_register_rules(client):
    bad = client.post("/api/auth/register", json={"username": "a!", "full_name": "x", "password": "Passw0rdX"})
    assert bad.status_code == 400
    assert client.post("/api/auth/register", json={"username": "okname", "full_name": "x", "password": "short1"}).status_code == 400
    assert client.post("/api/auth/register", json={"username": "okname", "full_name": "x", "password": "Passw0rdX"}).json["user"]["role"] == "admin"
    assert client.post("/api/auth/register", json={"username": "OKNAME", "full_name": "x", "password": "Passw0rdX"}).status_code == 409


def test_login_lockout(api):
    for _ in range(5):
        assert api.c.post("/api/auth/login", json={"username": "advocate", "password": "wrong1234"}).status_code == 401
    assert api.login("advocate").status_code == 429


def test_otp_flow(api):
    assert api.post("advocate", "/api/auth/otp/setup").status_code == 403           # step-up: password must be re-confirmed
    assert api.post("advocate", "/api/auth/otp/setup", json={"password": "wrong-pass1"}).status_code == 403
    s = api.post("advocate", "/api/auth/otp/setup", json={"password": "Passw0rdX"}).json
    assert api.post("advocate", "/api/auth/otp/enable", json={"code": "000000"}).status_code == 400
    assert api.post("advocate", "/api/auth/otp/enable", json={"code": otp_code(s["secret"])}).status_code == 200
    r = api.login("advocate")
    assert r.json["otp_required"] and "token" not in r.json
    assert api.c.post("/api/auth/otp/verify", json={"challenge": r.json["challenge"], "code": "123456"}).status_code == 401
    ok = api.c.post("/api/auth/otp/verify", json={"challenge": r.json["challenge"], "code": otp_code(s["secret"])})
    assert ok.status_code == 200 and ok.json["user"]["username"] == "advocate"


def test_qr_login_single_use(api):
    uid = api.get("admin1", "/api/users").json[1]["id"]
    q = api.post("admin1", f"/api/users/{uid}/qr").json
    assert q["qr_png_b64"]
    assert api.post("advocate", f"/api/users/{uid}/qr").status_code == 403
    r1 = api.c.post("/api/auth/qr-login", json={"token": q["token"]})
    assert r1.status_code == 200 and r1.json["user"]["username"] == "advocate"
    assert api.c.post("/api/auth/qr-login", json={"token": q["token"]}).status_code == 401


def test_legacy_biometric_endpoints_are_gone(api):
    """The old ECDSA 'biometric' login (no re-authentication to enrol, replayable challenge) was removed; passkeys replace it."""
    for path in ("register", "challenge", "login"):
        assert api.c.post(f"/api/auth/biometric/{path}", json={}).status_code in (404, 405)


def test_rbac_matrix(api):
    add_org(api)
    assert api.get("advocate", "/api/users").status_code == 403
    assert api.get("court1", "/api/evidence").status_code == 403
    assert api.get("court1", "/api/documents").json == []
    assert api.post("court1", "/api/cases", json={"title": "x"}).status_code == 403
    assert api.c.get("/api/documents").status_code == 401
    assert api.patch("admin1", f"/api/users/1", json={"role": "member"}).status_code == 400   # cannot self-demote


# ------------------------------------------------------------------ documents & ledger
def test_upload_hash_on_chain_and_verify(api):
    pdf = make_pdf()
    r = api.upload("advocate", pdf)
    assert r.status_code == 201, r.json
    assert r.json["sha256"] == sha256_hex(pdf) and r.json["doc_no"] == "DOC-001"
    blk = api.get("advocate", f"/api/chain/block/{r.json['block_index']}").json
    assert blk["txs"][0]["data"]["sha256"] == sha256_hex(pdf) and blk["txs"][0]["type"] == "DOC_VERSION"
    v = api.vget("/api/verify/DOC-001?h=" + sha256_hex(pdf)[:16]).json          # public, no auth (QR target)
    assert v["authentic"] and v["check"]["signature_valid"] and v["chain_valid"]
    assert not api.vget("/api/verify/DOC-001?h=deadbeef").json["authentic"]
    assert api.c.get("/api/documents/1/qr").status_code == 401                     # the QR holds the secret public reference
    assert api.get("advocate", "/api/documents/1/qr").mimetype == "image/png"


def test_duplicate_and_versioning(api):
    pdf1, pdf2 = make_pdf(), make_pdf("Amended agreement text. Second revision of the deed.")
    api.upload("advocate", pdf1)
    assert api.upload("advocate", pdf1, title="copy").status_code == 409
    assert api.get("advocate", "/api/documents").json[0]["doc_no"] == "DOC-001" and len(api.get("advocate", "/api/documents").json) == 1
    v2 = api.post("advocate", "/api/documents/1/versions", data={"file": (io.BytesIO(pdf2), "d.pdf")}, content_type="multipart/form-data")
    assert v2.status_code == 201 and v2.json["version"] == 2
    d = api.get("advocate", "/api/documents/1").json
    assert d["current_version"] == 2 and [x["version"] for x in d["versions"]] == [2, 1]
    # old version still verifiable via file upload, flagged as old
    old = api.c.post("/api/verify/upload", data={"file": (io.BytesIO(pdf1), "x.pdf")}, content_type="multipart/form-data").json
    assert old["authentic"] and old["is_current_version"] is False


def test_verify_upload_detects_altered_copy(api):
    pdf = make_pdf(); api.upload("advocate", pdf)
    from app.db import connect
    ref = connect(api.c.application.config["JL"].DB_PATH).execute("SELECT public_ref FROM documents WHERE doc_no='DOC-001'").fetchone()["public_ref"]
    r = api.c.post("/api/verify/upload", data={"file": (io.BytesIO(pdf + b" "), "x.pdf"), "doc_no": ref}, content_type="multipart/form-data").json
    assert not r["authentic"] and "tampering" in r["message"]
    # claiming a sequential number anonymously proves nothing and reveals nothing (no "this number exists" oracle)
    r = api.c.post("/api/verify/upload", data={"file": (io.BytesIO(pdf + b" "), "x.pdf"), "doc_no": "DOC-001"}, content_type="multipart/form-data").json
    assert not r["authentic"] and "tampering" not in r["message"]


def test_storage_tamper_detected_everywhere(api, app):
    r = api.upload("advocate", make_pdf()); cid = r.json["cid"]
    p = app.config["JL"].VAULT_DIR / cid
    raw = p.read_bytes(); p.write_bytes(raw[:-1] + bytes([raw[-1] ^ 0xFF]))
    assert api.get("advocate", "/api/documents/1/download").status_code == 409
    assert not api.vget("/api/verify/DOC-001").json["authentic"]
    assert api.get("advocate", "/api/documents/1").json["status"] == "Tampered"


def test_database_hash_tamper_detected(api, app):
    from app.db import connect
    api.upload("advocate", make_pdf())
    db = connect(app.config["JL"].DB_PATH); db.execute("UPDATE doc_versions SET sha256=?", ("0" * 64,))
    v = api.vget("/api/verify/DOC-001").json
    assert not v["authentic"] and "database hash" in v["check"]["reason"]


def test_chain_tamper_flagged_in_public_verify(api, app):
    from app.db import connect
    api.upload("advocate", make_pdf())
    db = connect(app.config["JL"].DB_PATH)
    row = db.execute("SELECT txs FROM blocks WHERE idx=1").fetchone()
    db.execute("UPDATE blocks SET txs=? WHERE idx=1", (row["txs"].replace('"version": 1', '"version": 9'),))
    v = api.vget("/api/verify/DOC-001").json
    assert v["chain_valid"] is False and v["authentic"] is False
    assert api.get("admin1", "/api/chain/validate").json["valid"] is False


def test_forgery_screening_rejects_edited_pdf(api):
    forged = make_edited_pdf()
    s = api.post("advocate", "/api/ai/screen", data={"file": (io.BytesIO(forged), "f.pdf")}, content_type="multipart/form-data").json
    assert s["risk"] >= 55 and s["verdict"] in ("suspicious", "rejected")
    api.c.put("/api/settings", headers=api.h("admin1"), json={"ai_reject_threshold": 50})
    r = api.upload("advocate", forged)
    assert r.status_code == 422 and r.json["screening"]["verdict"] == "rejected"
    assert api.get("advocate", "/api/documents").json[0]["status"] == "Flagged"
    assert api.get("advocate", "/api/chain").json["height"] == 1     # nothing recorded on-chain for a rejected file
    assert api.upload("advocate", make_pdf("A clean genuine document. Nothing edited here at all.")).status_code == 201


def test_edited_image_exif_flagged(api):
    from PIL import Image
    im = Image.new("RGB", (64, 64), "white"); ex = Image.Exif(); ex[305] = "Adobe Photoshop 25"
    b = io.BytesIO(); im.save(b, "JPEG", exif=ex)
    s = api.post("advocate", "/api/ai/screen", data={"file": (io.BytesIO(b.getvalue()), "s.jpg")}, content_type="multipart/form-data").json
    assert s["risk"] >= 35 and any("Photoshop".lower() in f["finding"].lower() for f in s["findings"])


# ------------------------------------------------------------------ evidence vault
def test_evidence_lockout_and_access(api, app):
    r = api.post("advocate", "/api/evidence", data={"name": "CCTV clip", "key": "Sup3rKey", "ev_type": "Digital File",
                 "file": (io.BytesIO(b"video-bytes"), "clip.mp4")}, content_type="multipart/form-data")
    assert r.status_code == 201 and r.json["ev_no"] == "EV-001" and "key_hash" not in r.json
    for i in range(2):
        w = api.post("advocate", "/api/evidence/1/access", json={"key": "nope"})
        assert w.status_code == 403 and w.json["attempts_left"] == 2 - i
    assert api.post("advocate", "/api/evidence/1/access", json={"key": "nope"}).status_code == 423
    assert api.post("advocate", "/api/evidence/1/access", json={"key": "Sup3rKey"}).status_code == 423   # locked even with right key
    from app.db import connect
    connect(app.config["JL"].DB_PATH).execute("UPDATE evidence SET locked_until=0")      # simulate the 30 s lock expiring
    ok = api.post("advocate", "/api/evidence/1/access", json={"key": "Sup3rKey"})
    assert ok.status_code == 200 and ok.json["integrity"] == "intact"
    f = api.get("advocate", f"/api/evidence/1/file?t={ok.json['download_token']}")
    assert f.data == b"video-bytes"
    assert api.get("advocate", "/api/evidence/1/file?t=bad").status_code == 403


def test_evidence_key_not_stored_plain(api, app):
    from app.db import connect
    api.post("advocate", "/api/evidence", json={"name": "Doc", "key": "PlainKey99"})
    row = connect(app.config["JL"].DB_PATH).execute("SELECT * FROM evidence").fetchone()
    assert "PlainKey99" not in "".join(str(row[k]) for k in row.keys())
    assert row["key_hash"].startswith("scrypt$")          # memory-hard KDF, not a bare SHA-256


# ------------------------------------------------------------------ cases / hearings / dashboard / reports
def test_cases_hearings_dashboard_reports(api):
    c = api.post("advocate", "/api/cases", json={"title": "Land dispute", "category": "Civil", "court": "District Court"}).json
    assert c["case_no"] == "CASE-001"
    assert api.post("advocate", "/api/hearings", json={"case_id": c["id"], "title": "Initial", "hearing_date": "bad"}).status_code == 400
    assert api.post("advocate", "/api/hearings", json={"case_id": c["id"], "title": "Initial", "hearing_date": "2099-01-02"}).status_code == 201
    api.upload("advocate", make_pdf(), case_id=c["id"])
    case = api.get("advocate", f"/api/cases/{c['id']}").json
    assert len(case["documents"]) == 1 and len(case["hearings"]) == 1
    d = api.get("admin1", "/api/dashboard").json
    assert (d["documents"], d["cases"], d["hearings"]) == (1, 1, 1) and d["upcoming"][0]["case_no"] == "CASE-001"
    s = api.get("advocate", "/api/reports/summary").json
    assert s["cases_by_category"] == {"Civil": 1} and s["documents_by_status"] == {"Verified": 1}
    csv = api.get("advocate", "/api/reports/cases.csv")
    assert csv.mimetype == "text/csv" and "CASE-001" in csv.data.decode()


def test_csv_formula_injection_neutralised(api):
    api.post("advocate", "/api/cases", json={"title": "=HYPERLINK(\"http://evil\")"})
    assert "'=HYPERLINK" in api.get("advocate", "/api/reports/cases.csv").data.decode()


# ------------------------------------------------------------------ consent-based sharing
def test_consent_based_sharing_flow(api):
    add_org(api)
    pdf = make_pdf(); api.upload("advocate", pdf)
    assert api.get("court1", "/api/documents/1/download").status_code == 404                  # no access yet
    sr = api.post("court1", "/api/share/requests", json={"doc_id": 1, "reason": "hearing"}).json
    assert sr["status"] == "consent_required"                                                 # step 9: needs owner consent
    assert api.post("admin1", f"/api/share/requests/{sr['id']}/decide", json={}).status_code == 409
    assert api.post("court1", "/api/documents/1/consents", json={"org_role": "court"}).status_code == 403
    assert api.post("advocate", "/api/documents/1/consents", json={"org_role": "bogus"}).status_code == 400
    con = api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"})
    assert con.status_code == 201
    assert api.post("admin1", f"/api/share/requests/{sr['id']}/decide", json={}).json["status"] == "approved"
    dl = api.get("court1", "/api/documents/1/download")
    assert dl.status_code == 200 and dl.data == pdf
    assert [d["doc_no"] for d in api.get("court1", "/api/documents").json] == ["DOC-001"]
    chain = api.get("admin1", "/api/chain?limit=50").json["blocks"]
    types = {t["type"] for b in chain for t in b["txs"]}
    assert {"CONSENT_GRANT", "SHARE_DECISION", "ACCESS_LOG", "DOC_VERSION"} <= types          # every step is on the ledger
    assert api.delete("advocate", f"/api/consents/{con.json['id']}").status_code == 200       # revoke -> access ends
    assert api.get("court1", "/api/documents/1/download").status_code == 404


def test_forged_consent_row_without_chain_record_is_not_honoured(api, app):
    from app.db import connect
    add_org(api); api.upload("advocate", make_pdf())
    db = connect(app.config["JL"].DB_PATH)       # attacker inserts a consent row directly in the DB, bypassing the ledger
    db.execute("INSERT INTO consents(doc_id,grantor_id,org_role,block_index,created_at) VALUES(1,2,'court',0,'x')")
    sr = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    assert sr["status"] == "consent_required"


# ------------------------------------------------------------------ audit trail
def test_activity_log_chain_and_tamper(api, app):
    from app.db import connect
    api.upload("advocate", make_pdf())
    assert api.get("admin1", "/api/activity/verify").json["valid"]
    acts = [a["action"] for a in api.get("admin1", "/api/activity").json]
    assert "DOC_UPLOAD" in acts and "REGISTER" in acts
    assert api.get("advocate", "/api/activity").status_code == 403
    db = connect(app.config["JL"].DB_PATH)
    db.execute("UPDATE activity SET detail='edited' WHERE id=2")
    v = api.get("admin1", "/api/activity/verify").json
    assert not v["valid"] and v["errors"][0]["id"] == 2
    db.execute("DELETE FROM activity WHERE id=3")
    assert not api.get("admin1", "/api/activity/verify").json["valid"]


# ------------------------------------------------------------------ AI legal assistant
def test_ai_assistant_local_engine(api):
    api.upload("advocate", make_pdf())
    s = api.post("advocate", "/api/ai/assistant", json={"doc_id": 1, "action": "summarize"}).json
    assert "Defendant" in s["result"] and "advisory" in s["disclaimer"] and s["engine"].startswith("local")
    e = api.post("advocate", "/api/ai/assistant", json={"doc_id": 1, "action": "explain"}).json
    assert {t["term"] for t in e["terms"]} >= {"plaintiff", "defendant", "indemnity", "jurisdiction"}
    q = api.post("advocate", "/api/ai/assistant", json={"doc_id": 1, "action": "ask", "question": "How much indemnity must the defendant pay?"}).json
    assert "5000" in q["result"]
    assert api.post("advocate", "/api/ai/assistant", json={"doc_id": 1, "action": "ask"}).status_code == 400
    assert api.post("advocate", "/api/ai/assistant", json={"doc_id": 99, "action": "summarize"}).status_code == 404


def test_chain_head_anchor_detects_remine(api, app):
    from app.db import connect
    api.upload("advocate", make_pdf())
    anchored = api.c.get("/api/chain/head").json["head_hash"]            # public, no login
    assert api.c.get("/api/chain/head").json["head_hash"] == anchored
    # attacker with full DB access rewrites block 1 AND re-mines it consistently
    import json
    from app.blockchain import Ledger
    db = connect(app.config["JL"].DB_PATH)
    b1 = db.execute("SELECT * FROM blocks WHERE idx=1").fetchone()
    txs = json.loads(b1["txs"]); txs[0]["data"]["sha256"] = "e" * 64
    db.execute("DELETE FROM blocks WHERE idx>=1")
    led = Ledger(db, difficulty=3, signer=app.config["SIGNER"], genesis=app.config["GENESIS"]); led.append(txs)   # attacker even holds the node key
    assert led.validate()["valid"]                                      # internally consistent forgery passes validate()...
    assert api.c.get("/api/chain/head").json["head_hash"] != anchored   # ...but cannot match the anchored head hash
