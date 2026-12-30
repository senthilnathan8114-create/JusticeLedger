"""Ownership squatting, disputes and registry verification."""
import io
import pytest
from app import create_app
from app.db import connect
from conftest import make_pdf

PW = "Passw0rdX"
DEED = "Sale deed: the vendor sells plot 42. The purchaser shall pay 50 lakh rupees. Title is clear."
PDFS = {}


def pdf(text):
    """One fixed byte string per text (make_pdf embeds a timestamp, and the whole point here is the SAME file twice)."""
    return PDFS.setdefault(text, make_pdf(text))


@pytest.fixture()
def w(tmp_path, monkeypatch):
    monkeypatch.setenv("JL_OWNERSHIP_REQUIRED", "1")
    app = create_app(tmp_path); c = app.test_client()
    tok = {}
    for u in ("boss", "squatter", "real"):
        tok[u] = {"Authorization": "Bearer " + c.post("/api/auth/register", json={"username": u, "full_name": u.title() + " X", "password": PW}).json["token"]}
    return app, c, tok


def up(c, h, text=DEED, name="deed.pdf", **extra):
    return c.post("/api/documents", headers=h, content_type="multipart/form-data",
                  data={"file": (io.BytesIO(pdf(text)), name), "title": "Deed", "declare": "1", "password": PW, **extra})


def dispute(c, h, text=DEED, statement="I am the purchaser named in this deed and hold the signed original.", **extra):
    return c.post("/api/disputes", headers=h, content_type="multipart/form-data",
                  data={"file": (io.BytesIO(pdf(text)), "deed.pdf"), "statement": statement, "declare": "1", "password": PW, **extra})


def test_duplicate_upload_by_someone_else_reveals_nothing_but_offers_a_dispute(w):
    app, c, t = w
    assert up(c, t["squatter"]).status_code == 201
    r = up(c, t["real"])
    assert r.status_code == 409 and r.json["can_dispute"] and r.json["code"] == "already_registered"
    assert "DOC-" not in r.get_data(as_text=True) and "squatter" not in r.get_data(as_text=True)    # no document number, no owner name
    own = up(c, t["squatter"])                                                                    # the owner re-uploading is told their own number
    assert own.status_code == 409 and "DOC-001" in own.json["error"] and own.json["code"] == "already_yours"


def test_dispute_is_signed_on_chain_and_marks_the_document_disputed(w):
    app, c, t = w
    up(c, t["squatter"])
    assert dispute(c, t["real"], statement="short").status_code == 400                           # needs a real statement
    assert dispute(c, t["real"], password="wrong-pass1").status_code == 401                      # re-authentication required
    assert dispute(c, t["real"], text="a completely different file. nothing registered").status_code == 404
    r = dispute(c, t["real"]); assert r.status_code == 201 and r.json["ref"] == "DSP-0001", r.json
    assert dispute(c, t["real"]).status_code == 409                                                # one open dispute per claimant
    assert dispute(c, t["squatter"]).status_code == 409                                            # the registered owner cannot dispute themselves
    blk = c.get(f"/api/chain/block/{r.json['block_index']}", headers=t["boss"]).json
    tx = blk["txs"][0]; assert tx["type"] == "OWNERSHIP_DISPUTE" and tx["data"]["claimant"] == "real" and tx["data"]["attestation"]["sig"]
    ref = connect(app.config["JL"].DB_PATH).execute("SELECT public_ref FROM documents").fetchone()["public_ref"]
    assert c.get(f"/api/verify/{ref}").json["ownership_status"] == "disputed"                    # everyone who verifies can see it
    assert c.get("/api/documents/1", headers=t["squatter"]).json["ownership_status"] == "disputed"


def test_who_can_see_disputes(w):
    app, c, t = w
    up(c, t["squatter"]); dispute(c, t["real"])
    adm = c.get("/api/disputes", headers=t["boss"]).json[0]
    own = c.get("/api/disputes", headers=t["squatter"]).json[0]
    clm = c.get("/api/disputes", headers=t["real"]).json[0]
    assert adm["doc_no"] == "DOC-001" and adm["claimant"] == "real" and adm["owner"] == "squatter"
    assert own["doc_no"] == "DOC-001" and own["claimant"] == "real"                               # the current owner is told
    assert "doc_no" not in clm and "owner" not in clm                                            # the claimant never learns whose document it is
    app.test_client().post("/api/auth/register", json={"username": "other", "full_name": "Other X", "password": PW})
    h = {"Authorization": "Bearer " + c.post("/api/auth/login", json={"username": "other", "password": PW}).json["token"]}
    assert c.get("/api/disputes", headers=h).json == []


def test_only_an_admin_resolves_and_transfer_moves_ownership_and_consents(w):
    app, c, t = w
    up(c, t["squatter"])
    c.post("/api/documents/1/consents", headers=t["squatter"], json={"org_role": "court"})
    d = dispute(c, t["real"]).json["dispute_id"]
    assert c.post(f"/api/disputes/{d}/resolve", headers=t["real"], json={"decision": "transfer", "note": "x" * 10}).status_code == 403
    assert c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "transfer"}).status_code == 400          # a reason is mandatory
    assert c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "maybe", "note": "n" * 10}).status_code == 400
    r = c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "transfer", "note": "Examined the registered sale deed original."})
    assert r.status_code == 200 and r.json["owner"] == "real"
    tx = c.get(f"/api/chain/block/{r.json['block_index']}", headers=t["boss"]).json["txs"][0]
    assert tx["type"] == "OWNERSHIP_DECISION" and tx["data"]["from_owner"] == "squatter" and tx["data"]["decided_by"] == "boss"
    assert c.get("/api/documents/1", headers=t["real"]).status_code == 200                    # new owner can open it
    assert c.get("/api/documents/1", headers=t["squatter"]).status_code == 404                # the squatter no longer can
    assert c.get("/api/consents", headers=t["real"]).json[0]["status"] == "revoked"            # the old owner's grants ended with the ownership
    assert c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "keep", "note": "n" * 10}).status_code == 409
    ref = connect(app.config["JL"].DB_PATH).execute("SELECT public_ref FROM documents").fetchone()["public_ref"]
    v = c.get(f"/api/verify/{ref}").json; assert v["ownership_status"] == "declared" and v["authentic"]     # original registration still verifies


def test_keep_decision_leaves_owner_and_clears_disputed_flag(w):
    app, c, t = w
    up(c, t["squatter"]); d = dispute(c, t["real"]).json["dispute_id"]
    assert c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "keep", "note": "Claim not supported by documents."}).json["owner"] == "squatter"
    assert c.get("/api/documents/1", headers=t["squatter"]).json["ownership_status"] == "declared"
    assert c.get("/api/disputes", headers=t["real"]).json[0]["status"] == "Dismissed"


def test_registry_can_mark_ownership_verified_only_without_an_open_dispute(w):
    app, c, t = w
    up(c, t["squatter"]); d = dispute(c, t["real"]).json["dispute_id"]
    assert c.post("/api/documents/1/ownership/verify", headers=t["squatter"], json={"note": "self-verify"}).status_code == 403
    assert c.post("/api/documents/1/ownership/verify", headers=t["boss"], json={"note": "Original seen"}).status_code == 409
    c.post(f"/api/disputes/{d}/resolve", headers=t["boss"], json={"decision": "keep", "note": "Claim not supported."})
    r = c.post("/api/documents/1/ownership/verify", headers=t["boss"], json={"note": "Paper original and ID examined on 2026-12-29."})
    assert r.status_code == 200 and r.json["ownership_status"] == "verified"
    assert c.get("/api/documents/1", headers=t["squatter"]).json["ownership_status"] == "verified"
