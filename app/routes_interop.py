"""/api/interop/* - external-system integration (e-filing / case-management) and webhook administration."""
import json
from flask import Blueprint, g, request, current_app
from . import access, audit, get_ledger, interop, proof
from .auth import login_required, can
from .db import get_db
from .services import verify_version
from .util import ok, err, body, rd, rds

bp = Blueprint("interop", __name__)


# ---------------------------------------------------------------- administration
@bp.post("/interop/keys")
@login_required("integrations.manage")
def create_key():
    b, db = body(), get_db()
    u = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1", (b.get("username") or "",)).fetchone()
    if not u or u["role"] != "efiling":
        return err("username must be an active account with the 'efiling' (E-filing system) role - create one under Members first")
    key = interop.new_api_key()
    cur = db.execute("INSERT INTO api_keys(name,key_hash,user_id,created_at) VALUES(?,?,?,?)", ((b.get("name") or u["username"])[:60], interop.key_hash(key), u["id"], audit.now_iso()))
    audit.log(db, g.user, "API_KEY_CREATED", f"for={u['username']} id={cur.lastrowid}")
    return ok({"id": cur.lastrowid, "api_key": key, "username": u["username"], "warning": "Shown once - store it in the external system's secret store. Send it as header X-API-Key."}, 201)


@bp.get("/interop/keys")
@login_required("integrations.manage")
def list_keys():
    return ok(rds(get_db().execute("SELECT k.id,k.name,k.active,k.created_at,u.username FROM api_keys k JOIN users u ON u.id=k.user_id ORDER BY k.id").fetchall()))


@bp.delete("/interop/keys/<int:kid>")
@login_required("integrations.manage")
def revoke_key(kid):
    get_db().execute("UPDATE api_keys SET active=0 WHERE id=?", (kid,))
    audit.log(get_db(), g.user, "API_KEY_REVOKED", str(kid))
    return ok({"revoked": True})


@bp.post("/interop/webhooks")
@login_required("integrations.manage")
def add_webhook():
    b, db = body(), get_db()
    ev = b.get("events") or sorted(interop.EVENTS)
    if not isinstance(ev, list) or not set(ev) <= interop.EVENTS:
        return err(f"events must be a subset of {sorted(interop.EVENTS)}")
    bad = interop.safe_url(b.get("url") or "")
    if bad:
        return err(bad)
    import secrets
    secret = "whsec_" + secrets.token_urlsafe(24)
    cur = db.execute("INSERT INTO webhooks(url,secret_enc,events,created_at) VALUES(?,?,?,?)",
                     (b["url"], current_app.config["KEYRING"].seal(secret.encode()), json.dumps(sorted(ev)), audit.now_iso()))
    audit.log(db, g.user, "WEBHOOK_ADDED", b["url"])
    return ok({"id": cur.lastrowid, "secret": secret, "events": sorted(ev), "warning": "Shown once. Verify deliveries with HMAC-SHA256(secret, timestamp + '.' + body)."}, 201)


@bp.get("/interop/webhooks")
@login_required("integrations.manage")
def list_webhooks():
    rows = get_db().execute("SELECT id,url,events,active,created_at FROM webhooks ORDER BY id").fetchall()
    return ok([{**rd(r), "events": json.loads(r["events"])} for r in rows])


@bp.delete("/interop/webhooks/<int:wid>")
@login_required("integrations.manage")
def del_webhook(wid):
    get_db().execute("DELETE FROM webhooks WHERE id=?", (wid,))
    audit.log(get_db(), g.user, "WEBHOOK_REMOVED", str(wid))
    return ok({"removed": True})


@bp.post("/interop/webhooks/<int:wid>/test")
@login_required("integrations.manage")
def test_webhook(wid):
    db = get_db()
    h = db.execute("SELECT * FROM webhooks WHERE id=?", (wid,)).fetchone()
    if not h:
        return err("webhook not found", 404)
    import time
    sec = current_app.config["KEYRING"].unseal(bytes(h["secret_enc"])).decode()
    payload = json.dumps({"event": "ping", "created": audit.now_iso()}, sort_keys=True).encode()
    ts = str(int(time.time()))
    try:
        (current_app.config.get("WEBHOOK_TRANSPORT") or interop.http_post)(h["url"], {"Content-Type": "application/json", "X-JL-Event": "ping", "X-JL-Timestamp": ts, "X-JL-Signature": interop.sign_body(sec, ts, payload)}, payload)
        return ok({"delivered": True})
    except Exception as e:
        return err(f"delivery failed: {type(e).__name__}", 502)


# ---------------------------------------------------------------- the external-system API (X-API-Key or normal login)
@bp.post("/interop/v1/filings")
@login_required("doc.write")
def file_document():
    """An e-filing system lodges a document against an existing case; it is screened, hashed, signed and put on the chain."""
    from .routes_core import create_document_record
    led = get_ledger()
    if not led.can_write():
        return err("this node is a read-only replica; send filings to a validator node", 503)
    f, db = request.form, get_db()
    case = db.execute("SELECT * FROM cases WHERE case_no=?", (f.get("case_no") or "",)).fetchone()
    cc, ca = access.case_clause(g.user)
    # An e-filing integration lodges by case number against any existing case (that is the registry-portal design); every other
    # role may only file into cases it can see. Reading a case back later still requires visibility (see case_status).
    if not case or (g.user["role"] != "efiling" and not db.execute("SELECT 1 FROM cases c WHERE c.id=? AND " + cc, [case["id"], *ca]).fetchone()):   # nosec B608
        return err("case_no not found", 404)
    file = request.files.get("file")
    if not file or not (f.get("title") or "").strip():
        return err("multipart form with 'file', 'title' and 'case_no' required")
    code, payload = create_document_record(db, g.user, file, f["title"].strip(), f.get("doc_type") or "Filing", case["id"])
    if code == 201:
        rec = led.record("FILING", payload["doc_no"], {"doc_no": payload["doc_no"], "case_no": case["case_no"], "system": g.user["username"],
                                                       "external_ref": (f.get("external_ref") or "")[:100], "sha256": payload["sha256"]}, actor=g.user["username"])
        payload["filing_block"] = rec["block_index"]
        audit.log(db, g.user, "EFILING", f"{payload['doc_no']} case={case['case_no']} ref={f.get('external_ref', '')[:40]}")
    return ok(payload, code)


@bp.get("/interop/v1/cases/<case_no>")
@login_required("case.read")
def case_status(case_no):
    db = get_db()
    c = db.execute("SELECT * FROM cases WHERE case_no=?", (case_no,)).fetchone()
    cc, ca = access.case_clause(g.user)
    # e-filing gateways address cases by number (same rule as filings); documents below are still limited to what they filed
    if not c or (g.user["role"] != "efiling" and not db.execute("SELECT 1 FROM cases c WHERE c.id=? AND " + cc, [c["id"], *ca]).fetchone()):   # nosec B608
        return err("case not found", 404)
    sql, args = "SELECT * FROM documents WHERE case_id=?", [c["id"]]
    if not access.is_admin(g.user):                 # everyone else sees only documents they filed themselves
        sql += " AND owner_id=?"; args.append(g.user["id"])
    docs = []
    for d in db.execute(sql, args).fetchall():
        v = db.execute("SELECT sha256,block_index FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
        docs.append({"doc_no": d["doc_no"], "title": d["title"], "status": d["status"], "version": d["current_version"],
                     "sha256": v["sha256"] if v else None, "block_index": v["block_index"] if v else None})
    hs = rds(db.execute("SELECT title,hearing_date,court,status FROM hearings WHERE case_id=? ORDER BY hearing_date", (c["id"],)).fetchall())
    return ok({"case_no": c["case_no"], "title": c["title"], "category": c["category"], "status": c["status"], "court": c["court"], "hearings": hs, "documents": docs})


def _own_doc(db, user, doc_no):
    d = db.execute("SELECT * FROM documents WHERE doc_no=?", (doc_no.upper(),)).fetchone()
    return d if d and d["current_version"] and (d["owner_id"] == user["id"] or can(user, "*")) else None


@bp.get("/interop/v1/documents/<doc_no>/proof")
@login_required("verify")
def doc_proof(doc_no):
    db = get_db()
    d = _own_doc(db, g.user, doc_no)
    if not d:
        return err("document not found", 404)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
    pkg = proof.build_package(get_ledger(), d["doc_no"], v, current_app.config["GENESIS"].get("network"))
    return ok(pkg) if pkg else err("no ledger record", 404)


@bp.get("/interop/v1/documents/<doc_no>/status")
@login_required("verify")
def doc_status(doc_no):
    db = get_db()
    d = _own_doc(db, g.user, doc_no)
    if not d:
        return err("document not found", 404)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
    chk = verify_version(db, get_ledger(), v)
    return ok({"doc_no": d["doc_no"], "status": d["status"], "authentic": chk["ok"], "reason": chk["reason"], "sha256": v["sha256"], "block_index": v["block_index"]})
