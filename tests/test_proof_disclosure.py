import copy, json, subprocess, sys
from pathlib import Path
from conftest import make_pdf, add_org
from app import proof
from app.blockchain import sha256_hex

DEED = ("SALE DEED. The Vendor sells Plot 42 at Anna Nagar to the Purchaser. The sale price is Rs 50,00,000. "
        "The Vendor warrants clear title. The District Court has jurisdiction over any dispute. Witness: R. Kumar.")
ROOT = Path(__file__).resolve().parent.parent


def up(api, text=DEED, user="advocate", **kw):
    r = api.upload(user, make_pdf(text), **kw)
    assert r.status_code == 201, r.json
    return r.json


# ------------------------------------------------------------------ proof package
def test_proof_package_verifies_offline_with_trusted_genesis(api, app):
    pdf = make_pdf(DEED); api.upload("advocate", pdf)
    pkg = api.get("advocate", "/api/documents/1/proof").json
    trusted = proof.trusted_from_genesis(app.config["GENESIS"])
    res = proof.verify_package(pkg, pdf, trusted)
    assert res["valid"], [c for c in res["checks"] if not c["ok"]]
    names = " ".join(c["check"] for c in res["checks"])
    assert "personal signature" in names and "trusted validator" in names and "Merkle" in names


def test_proof_package_rejects_every_kind_of_tampering(api, app):
    pdf = make_pdf(DEED); api.upload("advocate", pdf)
    pkg = api.get("advocate", "/api/documents/1/proof").json
    trusted = proof.trusted_from_genesis(app.config["GENESIS"])
    assert not proof.verify_package(pkg, pdf + b"x", trusted)["valid"]                        # different file
    t = copy.deepcopy(pkg); t["transaction"]["data"]["sha256"] = "0" * 64; t["document"]["sha256"] = "0" * 64
    assert not proof.verify_package(t, None, trusted)["valid"]                                 # edited transaction
    t = copy.deepcopy(pkg); t["block"]["validator"] = "ab" * 32
    assert not proof.verify_package(t, None, trusted)["valid"]                                 # forged validator
    t = copy.deepcopy(pkg); t["transaction"]["data"]["uploader"] = "someone_else"
    assert not proof.verify_package(t, None, trusted)["valid"]                                 # claimed other uploader
    assert not proof.verify_package(pkg, None, ["cd" * 32])["valid"]                           # validator not trusted by verifier
    assert "WARNING" in proof.verify_package(pkg, None)["trust_note"]


def test_offline_cli_exit_codes(api, app, tmp_path):
    pdf = make_pdf(DEED); api.upload("advocate", pdf)
    (tmp_path / "p.json").write_text(json.dumps(api.get("advocate", "/api/documents/1/proof").json))
    (tmp_path / "f.pdf").write_bytes(pdf); (tmp_path / "other.pdf").write_bytes(make_pdf("different"))
    (tmp_path / "g.json").write_text(json.dumps(app.config["GENESIS"]))
    run = lambda *a: subprocess.run([sys.executable, "-I", str(ROOT / "verify_package.py"), *a], cwd=ROOT, capture_output=True, text=True)
    ok_ = run(str(tmp_path / "p.json"), "--file", str(tmp_path / "f.pdf"), "--genesis", str(tmp_path / "g.json"))
    assert ok_.returncode == 0 and "RESULT: VALID" in ok_.stdout, ok_.stdout + ok_.stderr
    bad = run(str(tmp_path / "p.json"), "--file", str(tmp_path / "other.pdf"), "--genesis", str(tmp_path / "g.json"))
    assert bad.returncode == 1 and "[FAIL]" in bad.stdout
    assert "flask" not in subprocess.run([sys.executable, "-I", "-c", "import sys,types,os;sys.argv=['x'];p=types.ModuleType('app');p.__path__=[os.path.join(%r,'app')];sys.modules['app']=p;import app.proof;print(sorted(m for m in sys.modules if m.startswith(('flask','werkzeug'))))" % str(ROOT)],
                                         capture_output=True, text=True).stdout.lower()       # verifier never loads the web framework


def test_public_package_check_and_access_control(api, app):
    add_org(api); api.upload("advocate", make_pdf(DEED))
    assert api.get("court1", "/api/documents/1/proof").status_code == 404                      # no access to unshared doc
    assert api.c.get("/api/documents/1/proof").status_code == 401
    pkg = api.get("advocate", "/api/documents/1/proof").json
    assert api.c.post("/api/verify/package", json={"package": pkg}).json["valid"]               # public endpoint, no login
    pkg["block"]["nonce"] += 1
    assert not api.c.post("/api/verify/package", json={"package": pkg}).json["valid"]


# ------------------------------------------------------------------ per-user digital signatures
def test_upload_carries_personal_signature_and_binding_is_enforced(api, app):
    from app.db import connect
    api.upload("advocate", make_pdf(DEED))
    v = api.vget("/api/verify/DOC-001").json
    assert v["authentic"] and v["check"]["uploader_signature_valid"] is True
    db = connect(app.config["JL"].DB_PATH)                     # attacker swaps the uploader's registered key in the DB
    db.execute("UPDATE users SET sign_pub=? WHERE username='advocate'", ("ab" * 32,))
    v = api.vget("/api/verify/DOC-001").json
    assert not v["authentic"] and "personal signature" in v["check"]["reason"]


def test_every_user_gets_a_key_and_private_key_never_leaks(api):
    me = api.get("advocate", "/api/auth/me").json["user"]
    assert "sign_priv_enc" not in me and "pw_hash" not in me
    r = api.post("admin1", "/api/users", json={"username": "newbie", "full_name": "N", "role": "member", "password": "Passw0rdX"})
    assert r.status_code == 201 and "sign_priv_enc" not in r.json


# ------------------------------------------------------------------ selective disclosure
def test_selective_disclosure_roundtrip_and_hidden_lines_stay_hidden(api, app):
    up(api)
    ch = api.get("advocate", "/api/documents/1/chunks").json
    assert len(ch["chunks"]) >= 4
    price = next(c["index"] for c in ch["chunks"] if "50,00,000" in c["text"])
    title = ch["chunks"][0]["index"]
    d = api.post("advocate", "/api/documents/1/disclose", json={"reveal": [title, price], "recipient": "Income Tax Dept", "purpose": "valuation"})
    assert d.status_code == 200, d.json
    pkg = d.json
    blob = json.dumps(pkg["revealed"])
    assert "Vendor warrants" not in blob and "Witness" not in blob                            # undisclosed lines are absent
    pub = api.c.post("/api/verify/disclosure", json={"package": pkg}).json                    # public, no login
    assert pub["valid"] and {r["index"] for r in pub["revealed_lines"]} == {title, price}
    assert proof.verify_disclosure_package(pkg, proof.trusted_from_genesis(app.config["GENESIS"]))["valid"]   # fully offline
    chain = api.get("admin1", "/api/chain?limit=50").json["blocks"]
    disc = [t for b in chain for t in b["txs"] if t["type"] == "DISCLOSURE"]
    assert disc and disc[0]["data"]["lines"] == sorted([title, price]) and disc[0]["data"]["recipient"] == "Income Tax Dept"


def test_altered_or_forged_disclosure_is_rejected(api, app):
    up(api)
    pkg = api.post("advocate", "/api/documents/1/disclose", json={"reveal": [1]}).json
    trusted = proof.trusted_from_genesis(app.config["GENESIS"])
    t = copy.deepcopy(pkg); t["revealed"][0]["text"] = "The sale price is Rs 5,00,000."
    assert not api.c.post("/api/verify/disclosure", json={"package": t}).json["valid"]
    t = copy.deepcopy(pkg); t["content_root"] = sha256_hex(b"forged")
    assert not proof.verify_disclosure_package(t, trusted)["valid"]
    t = copy.deepcopy(pkg); t["revealed"][0]["index"] = 2          # claim the line is somewhere else
    assert not proof.verify_disclosure_package(t, trusted)["valid"]
    assert api.c.post("/api/verify/disclosure", json={"package": {"x": 1}}).status_code == 400


def test_disclosure_permissions_and_validation(api):
    up(api)
    api.reg("other_member", "Other")
    assert api.post("other_member", "/api/documents/1/disclose", json={"reveal": [0]}).status_code in (403, 404)
    assert api.post("advocate", "/api/documents/1/disclose", json={"reveal": []}).status_code == 400
    assert api.post("advocate", "/api/documents/1/disclose", json={"reveal": [999]}).status_code == 400
    assert api.post("admin1", "/api/documents/1/disclose", json={"reveal": [0]}).status_code == 200   # admin may


def test_disclosure_and_signing_survive_master_key_rotation(api):
    up(api)
    assert api.post("admin1", "/api/keys/rotate", json={"password": "Passw0rdX"}).status_code == 200
    pkg = api.post("advocate", "/api/documents/1/disclose", json={"reveal": [1]}).json
    assert api.c.post("/api/verify/disclosure", json={"package": pkg}).json["valid"]
    up(api, "A brand new petition text. Filed after the key rotation.", title="Petition")             # signing key unsealed with the NEW key
    v = api.vget("/api/verify/DOC-002").json
    assert v["authentic"] and v["check"]["uploader_signature_valid"] is True
    st = api.get("admin1", "/api/keys/status").json
    assert st["search_index_uses_versions"] == [2] and st["vault_files_use_versions"] == [2]


# ------------------------------------------------------------------ search
def test_concept_search_finds_documents_without_exact_words(api):
    up(api, DEED, title="Deed A")
    up(api, "AFFIDAVIT. The deponent states that an unauthorised transfer was made from the bank account.", title="Bank statement")
    api.post("advocate", "/api/cases", json={"title": "Online banking fraud", "category": "Cyber"})
    r = api.get("advocate", "/api/search?q=property dispute").json
    assert r["results"][0]["ref"] == "DOC-001" and r["results"][0]["kind"] == "document"
    r2 = api.get("advocate", "/api/search?q=cheating").json                                   # 'fraud' concept: matches a doc and a case
    assert {x["kind"] for x in r2["results"]} >= {"document", "case"}
    assert api.get("advocate", "/api/search?q=a").status_code == 400
    assert api.get("advocate", "/api/search?q=zzzzqqqq").json["results"] == []


def test_search_respects_sharing_boundaries(api):
    add_org(api); up(api, DEED)
    assert api.get("court1", "/api/search?q=plot deed").json["results"] == []
    assert api.c.get("/api/search?q=plot deed").status_code == 401


# ------------------------------------------------------------------ privacy export + pilot survey
def test_my_data_export_contains_no_secrets(api):
    up(api)
    e = api.get("advocate", "/api/me/export").json
    assert e["documents_owned"][0]["doc_no"] == "DOC-001" and e["profile"]["username"] == "advocate"
    assert "pw_hash" not in json.dumps(e) and "sign_priv_enc" not in json.dumps(e)


def test_sus_scoring_and_summary(api):
    assert api.post("advocate", "/api/feedback", json={"answers": [5, 1, 5, 1, 5, 1, 5, 1, 5, 1]}).json["sus_score"] == 100.0
    assert api.post("advocate", "/api/feedback", json={"answers": [3] * 10, "comments": "ok", "task_seconds": {"upload": 40}}).json["sus_score"] == 50.0
    assert api.post("advocate", "/api/feedback", json={"answers": [1, 5, 1, 5, 1, 5, 1, 5, 1, 5]}).json["sus_score"] == 0.0
    for bad in ([1] * 9, [0] * 10, [6] * 10, "x", [True] * 10):
        assert api.post("advocate", "/api/feedback", json={"answers": bad}).status_code == 400
    s = api.get("admin1", "/api/feedback/summary").json
    assert s["responses"] == 3 and s["sus_mean"] == 50.0 and "below" in s["interpretation"] and s["task_seconds_median"] == {"upload": 40.0}
    assert api.get("advocate", "/api/feedback/summary").status_code == 403       # raw comments from all users: administrators only
    assert len(api.c.get("/api/feedback/questions").json["questions"]) == 10
