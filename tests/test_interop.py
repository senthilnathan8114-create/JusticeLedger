import io, json
from conftest import make_pdf, add_org
from app import create_app, interop, proof

PW = "Passw0rdX"


def efiling_key(api, username="efile_sys", name="District e-filing"):
    api.post("admin1", "/api/users", json={"username": username, "full_name": "E-filing gateway", "role": "efiling", "password": PW})
    r = api.post("admin1", "/api/interop/keys", json={"username": username, "name": name})
    assert r.status_code == 201, r.json
    return r.json["api_key"]


def filing(api, key, case_no="CASE-001", pdf=None, **extra):
    return api.c.post("/api/interop/v1/filings", headers={"X-API-Key": key},
                      data={"file": (io.BytesIO(pdf or make_pdf("Filed plaint. The Plaintiff claims damages.")), "plaint.pdf"), "title": "Plaint", "case_no": case_no, **extra},
                      content_type="multipart/form-data")


def test_api_key_lifecycle_and_least_privilege(api):
    api.post("advocate", "/api/cases", json={"title": "Land dispute"})
    key = efiling_key(api)
    assert key.startswith("jlk_")
    assert api.post("advocate", "/api/interop/keys", json={"username": "efile_sys"}).status_code == 403              # admin only
    assert api.post("admin1", "/api/interop/keys", json={"username": "advocate"}).status_code == 400                  # must be an efiling account
    keys = api.get("admin1", "/api/interop/keys").json
    assert keys[0]["username"] == "efile_sys" and "key_hash" not in json.dumps(keys) and key not in json.dumps(keys)
    # a filing key can file and read case status, but cannot browse documents, evidence, users, or the admin APIs
    h = {"X-API-Key": key}
    assert api.c.get("/api/documents", headers=h).status_code == 403
    assert api.c.get("/api/evidence", headers=h).status_code == 403
    assert api.c.get("/api/users", headers=h).status_code == 403
    assert api.c.get("/api/interop/keys", headers=h).status_code == 403
    assert api.c.get("/api/interop/v1/cases/CASE-001", headers={"X-API-Key": "jlk_wrong"}).status_code == 401
    assert api.c.get("/api/interop/v1/cases/CASE-001").status_code == 401


def test_efiling_goes_through_the_full_blockchain_pipeline(api, app):
    api.post("advocate", "/api/cases", json={"title": "Land dispute", "court": "District Court"})
    key = efiling_key(api)
    r = filing(api, key, external_ref="EFILE-2026-0042")
    assert r.status_code == 201, r.json
    p = r.json
    assert p["doc_no"] == "DOC-001" and p["filing_block"] > p["block_index"] and p["signed_by"] == "efile_sys"
    types = {t["type"] for b in api.get("admin1", "/api/chain?limit=50").json["blocks"] for t in b["txs"]}
    assert {"DOC_VERSION", "FILING"} <= types
    v = api.vget("/api/verify/DOC-001").json                                              # public verification works for filed docs
    assert v["authentic"] and v["check"]["uploader_signature_valid"] is True
    # the integration can fetch the blockchain proof for what it filed, and it verifies offline
    pkg = api.c.get("/api/interop/v1/documents/DOC-001/proof", headers={"X-API-Key": key}).json
    assert proof.verify_package(pkg, None, proof.trusted_from_genesis(app.config["GENESIS"]))["valid"]
    st = api.c.get("/api/interop/v1/documents/DOC-001/status", headers={"X-API-Key": key}).json
    assert st["authentic"] and st["sha256"] == p["sha256"]


def test_filing_validation_and_duplicate_and_forgery_screening(api):
    api.post("advocate", "/api/cases", json={"title": "Land dispute"})
    key = efiling_key(api)
    assert filing(api, key, case_no="CASE-999").status_code == 404
    pdf = make_pdf("Unique filing text. Second line of the filing.")
    assert filing(api, key, pdf=pdf).status_code == 201
    assert filing(api, key, pdf=pdf).status_code == 409                                    # identical file refused
    from conftest import make_edited_pdf
    api.c.put("/api/settings", headers=api.h("admin1"), json={"ai_reject_threshold": 50})
    assert filing(api, key, pdf=make_edited_pdf()).status_code == 422                      # same AI forgery screen as the web UI
    assert api.c.post("/api/interop/v1/filings", headers={"X-API-Key": key}, data={"title": "x", "case_no": "CASE-001"}, content_type="multipart/form-data").status_code == 400


def test_case_status_shows_only_own_filings_to_integrations(api):
    api.post("advocate", "/api/cases", json={"title": "Land dispute"})
    api.upload("advocate", make_pdf("Advocate's private document. Not for the gateway."), case_id=1, title="Private")
    key = efiling_key(api)
    filing(api, key)
    c = api.c.get("/api/interop/v1/cases/CASE-001", headers={"X-API-Key": key}).json
    assert [d["title"] for d in c["documents"]] == ["Plaint"] and c["case_no"] == "CASE-001"
    assert api.c.get("/api/interop/v1/documents/DOC-001/status", headers={"X-API-Key": key}).status_code == 404   # not theirs
    full = api.get("advocate", "/api/interop/v1/cases/CASE-001").json
    assert [d["doc_no"] for d in full["documents"]] == ["DOC-001"]                        # a member sees only what they own (BOLA fix)
    assert len(api.get("admin1", "/api/interop/v1/cases/CASE-001").json["documents"]) == 2   # administrators see everything


def test_revoked_key_stops_working(api):
    api.post("advocate", "/api/cases", json={"title": "x"})
    key = efiling_key(api)
    assert api.c.get("/api/interop/v1/cases/CASE-001", headers={"X-API-Key": key}).status_code == 200
    assert api.delete("admin1", "/api/interop/keys/1").status_code == 200
    assert api.c.get("/api/interop/v1/cases/CASE-001", headers={"X-API-Key": key}).status_code == 401


# ------------------------------------------------------------------ webhooks
def hook_app(tmp_path):
    sent = []
    app = create_app(tmp_path, webhook_transport=lambda url, headers, body: sent.append((url, headers, body)))
    from conftest import Api
    a = Api(app.test_client()); a.reg("admin1", "A"); a.reg("advocate", "B")
    return app, a, sent


def test_webhooks_are_signed_authentic_and_replay_safe(tmp_path):
    app, a, sent = hook_app(tmp_path)
    w = a.post("admin1", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/hook", "events": ["document.registered", "case.created"]})
    assert w.status_code == 201 and w.json["secret"].startswith("whsec_")
    secret = w.json["secret"]
    a.post("advocate", "/api/cases", json={"title": "C1"})
    a.upload("advocate", make_pdf("Webhook test text. Another line here."))
    events = [json.loads(b)["event"] for _, _, b in sent]
    assert events == ["case.created", "document.registered"]
    url, hdr, body = sent[1]
    assert interop.verify_signature(secret, hdr["X-JL-Timestamp"], body, hdr["X-JL-Signature"])
    assert not interop.verify_signature("whsec_wrong", hdr["X-JL-Timestamp"], body, hdr["X-JL-Signature"])
    assert not interop.verify_signature(secret, hdr["X-JL-Timestamp"], body + b" ", hdr["X-JL-Signature"])         # body altered
    assert not interop.verify_signature(secret, "1000000000", body, interop.sign_body(secret, "1000000000", body))  # replay of an old delivery
    data = json.loads(body)["data"]
    assert set(data) == {"doc_no", "version", "sha256", "block_index"}                     # identifiers/hashes only - no content or names


def test_webhook_secret_is_sealed_and_survives_key_rotation(tmp_path):
    from app.db import connect
    app, a, sent = hook_app(tmp_path)
    secret = a.post("admin1", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/h"}).json["secret"]
    raw = bytes(connect(app.config["JL"].DB_PATH).execute("SELECT secret_enc FROM webhooks").fetchone()[0])
    assert secret.encode() not in raw
    assert a.post("admin1", "/api/keys/rotate", json={"password": PW}).status_code == 200
    a.post("advocate", "/api/cases", json={"title": "after rotation"})
    _, hdr, body = sent[-1]
    assert interop.verify_signature(secret, hdr["X-JL-Timestamp"], body, hdr["X-JL-Signature"])                      # still signs correctly


def test_webhook_validation_ssrf_and_failure_isolation(tmp_path):
    app, a, sent = hook_app(tmp_path)
    for bad in ("http://169.254.169.254/latest/meta-data", "ftp://x/y", "http://user:pw@127.0.0.1/h", "not a url"):
        assert a.post("admin1", "/api/interop/webhooks", json={"url": bad}).status_code == 400, bad
    assert a.post("admin1", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/h", "events": ["bogus"]}).status_code == 400
    assert a.post("advocate", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/h"}).status_code == 403
    # a dead receiver must never break the court's own operation
    def boom(*_): raise ConnectionError("receiver down")
    app2 = create_app(tmp_path / "n2", webhook_transport=boom)
    from conftest import Api
    b = Api(app2.test_client()); b.reg("admin1", "A"); b.reg("advocate", "B")
    b.post("admin1", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/h"})
    assert b.upload("advocate", make_pdf("Resilience test. Delivery will fail.")).status_code == 201
    assert any(x["action"] == "WEBHOOK_FAILED" for x in b.get("admin1", "/api/activity").json)


def test_share_and_tamper_events(tmp_path):
    app, a, sent = hook_app(tmp_path)
    a.post("admin1", "/api/interop/webhooks", json={"url": "http://127.0.0.1:9/h", "events": ["share.decided", "tamper.detected"]})
    a.post("admin1", "/api/users", json={"username": "court1", "full_name": "C", "role": "court", "password": PW}); a.login("court1")
    r = a.upload("advocate", make_pdf("Shared doc text. For the court."))
    a.post("advocate", "/api/documents/1/consents", json={"org_role": "court"})
    sid = a.post("court1", "/api/share/requests", json={"doc_id": 1}).json["id"]
    a.post("admin1", f"/api/share/requests/{sid}/decide", json={})
    assert [json.loads(b)["event"] for _, _, b in sent] == ["share.decided"]
    p = app.config["JL"].VAULT_DIR / r.json["cid"]; raw = p.read_bytes(); p.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    assert a.get("advocate", "/api/documents/1/download").status_code == 409
    assert json.loads(sent[-1][2])["event"] == "tamper.detected"
