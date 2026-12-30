"""Shared domain services: store/verify document versions against the ledger, sharing visibility."""
import base64, json, os
from flask import current_app
from cryptography.exceptions import InvalidSignature
from . import audit, ai, usersign, redaction, interop, ownership
from .blockchain import sha256_hex, canon
from .db import get_setting
from .storage import IntegrityError
from .util import DOC_TYPES, safe_filename, upload_mime, upload_problem


def vault():
    return current_app.config["VAULT"]


def signer():
    return current_app.config["SIGNER"]


def _sig_payload(d):
    return canon({k: d[k] for k in ("doc_no", "version", "sha256", "uploader", "cid")})


def next_no(db, table, col, prefix, rowid):
    no = f"{prefix}-{rowid:03d}"
    db.execute(f"UPDATE {table} SET {col}=? WHERE id=?", (no, rowid))
    return no


def store_version(db, ledger, user, doc, data, filename, mime, ownership_form=None):
    """Screen -> dedupe -> encrypt+store -> hash on chain -> sign. Returns (http_status, payload)."""
    bad = upload_problem(filename, DOC_TYPES)
    if bad:
        return 415, {"error": bad}
    filename, mime = safe_filename(filename), upload_mime(filename, DOC_TYPES)
    sha = sha256_hex(data)
    report = ai.screen_document(data, filename, mime, get_setting(db, "ai_reject_threshold"))
    if report["verdict"] == "rejected":
        db.execute("UPDATE documents SET status=CASE WHEN current_version=0 THEN 'Flagged' ELSE status END WHERE id=?", (doc["id"],))
        audit.log(db, user, "DOC_REJECTED", f"{doc['doc_no']} risk={report['risk']}")
        interop.notify("document.rejected", {"doc_no": doc["doc_no"], "risk": report["risk"]})
        return 422, {"error": "document rejected by AI screening - suspected forgery or alteration", "screening": report,
                     "doc_no": doc["doc_no"]}
    dup = db.execute("SELECT d.doc_no, d.owner_id, v.version FROM doc_versions v JOIN documents d ON d.id=v.doc_id WHERE v.sha256=?", (sha,)).fetchone()
    if dup and dup["owner_id"] == user["id"]:
        return 409, {"error": f"you already registered this file as {dup['doc_no']} v{dup['version']}", "sha256": sha, "code": "already_yours"}
    if dup:                       # somebody else holds it: say so, but never reveal WHICH document or who (that would be a lookup oracle)
        return 409, {"error": "this exact file is already registered under another account. If you hold the original and believe the "
                              "registration is wrong, file an ownership dispute.", "sha256": sha, "code": "already_registered",
                     "can_dispute": True}
    own = None
    if ownership_form is not None:      # web uploads: re-authenticate + signed declaration BEFORE anything is stored
        own, bad = ownership.attest(db, current_app.config["KEYRING"], user, ownership_form, sha)
        if bad:
            return bad[1], {"error": bad[0], "ownership_required": True}
    version = db.execute("SELECT COALESCE(MAX(version),0)+1 v FROM doc_versions WHERE doc_id=?", (doc["id"],)).fetchone()["v"]
    ring = current_app.config["KEYRING"]
    cid = vault().put(data)
    text = ai.extract_text(data, filename, mime)       # searchable text is kept only in sealed (encrypted) form
    tx = {"doc_no": doc["doc_no"], "version": version, "sha256": sha, "uploader": user["username"], "cid": cid,
          "size": len(data), "filename": filename}
    if own:
        tx["ownership"] = own
    tx["signature"] = base64.b64encode(signer().sign(_sig_payload(tx))).decode()                 # institution
    tx["uploader_pub"], tx["uploader_sig"] = usersign.sign(db, ring, user, _sig_payload(tx))       # the person
    chunks, secret, root = redaction.split_chunks(text), None, None
    if chunks:                                          # Merkle root over salted lines enables selective disclosure
        secret = os.urandom(32)
        root = redaction.root_of(redaction.leaves_of(secret, chunks))
        tx["content_root"], tx["chunk_count"] = root, len(chunks)
    rec = ledger.record("DOC_VERSION", doc["doc_no"], tx, actor=user["username"])
    db.execute("INSERT INTO doc_versions(doc_id,version,filename,mime,size,sha256,cid,block_index,ai_score,ai_report,signature,uploaded_by,created_at,content_root,chunk_count,redact_secret_enc)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (doc["id"], version, filename, mime, len(data), sha, cid, rec["block_index"], report["match_level"],
                json.dumps(report), tx["signature"], user["id"], audit.now_iso(), root, len(chunks) if chunks else None,
                ring.seal(secret) if secret else None))
    if text.strip():
        db.execute("INSERT OR REPLACE INTO doc_text(doc_id,version,text_enc) VALUES(?,?,?)",
                   (doc["id"], version, current_app.config["KEYRING"].seal(text[:200000].encode())))
    db.execute("UPDATE documents SET status='Verified', current_version=? WHERE id=?", (version, doc["id"]))
    audit.log(db, user, "DOC_UPLOAD" if version == 1 else "DOC_VERSION", f"{doc['doc_no']} v{version} block={rec['block_index']}")
    interop.notify("document.registered", {"doc_no": doc["doc_no"], "version": version, "sha256": sha, "block_index": rec["block_index"]})
    return 201, {"doc_no": doc["doc_no"], "version": version, "sha256": sha, "cid": cid, "block_index": rec["block_index"],
                 "block_hash": rec["block_hash"], "screening": report, "content_root": root,
                 "signed_by": user["username"], "ownership_attested": bool(own)}


def verify_version(db, ledger, ver):
    """Compare the stored file against the hash recorded ON THE LEDGER (not merely the database copy)."""
    out = {"version": ver["version"], "block_index": ver["block_index"], "sha256_db": ver["sha256"]}
    tx = ledger.find_tx(ver["block_index"], "DOC_VERSION")
    if not tx:
        return {**out, "ok": False, "status": "no_chain_record", "reason": "no matching transaction on the ledger"}
    out["sha256_chain"] = tx["data"]["sha256"]
    try:
        out["sha256_computed"] = sha256_hex(vault().get(ver["cid"]))
    except IntegrityError as e:
        return {**out, "ok": False, "status": "tampered", "reason": str(e)}
    try:
        signer().public_key().verify(base64.b64decode(tx["data"]["signature"]), _sig_payload(tx["data"]))
        out["signature_valid"] = True
    except (InvalidSignature, KeyError, ValueError):
        out["signature_valid"] = False
    if out["sha256_computed"] != out["sha256_chain"]:
        return {**out, "ok": False, "status": "tampered", "reason": "recomputed hash differs from ledger hash"}
    if ver["sha256"] != out["sha256_chain"]:
        return {**out, "ok": False, "status": "tampered", "reason": "database hash differs from ledger hash"}
    d = tx["data"]
    out["uploader_signature_valid"] = None
    if d.get("uploader_sig"):          # the person's own signature, checked against the key registered for that account
        reg = db.execute("SELECT sign_pub FROM users WHERE username=?", (d["uploader"],)).fetchone()
        out["uploader_signature_valid"] = bool(reg and reg["sign_pub"] == d.get("uploader_pub")
                                               and usersign.verify(d["uploader_pub"], _sig_payload(d), d["uploader_sig"]))
    out["ownership"] = None             # signed ownership declaration (present for web uploads); a bad one fails verification
    if d.get("ownership"):
        out["ownership"] = {"valid": ownership.verify(d["ownership"], d["sha256"], d["uploader"]), "at": d["ownership"].get("at"),
                            "issued_by": d["ownership"].get("issued_by"), "reference": d["ownership"].get("reference")}
    sig_ok_ = out["signature_valid"] and out["uploader_signature_valid"] is not False and (out["ownership"] is None or out["ownership"]["valid"])
    reason = ("hash matches ledger" if sig_ok_ else
              "institutional signature invalid" if not out["signature_valid"] else "uploader's personal signature invalid" if out["uploader_signature_valid"] is False else "ownership declaration signature invalid")
    return {**out, "ok": sig_ok_, "status": "verified" if sig_ok_ else "bad_signature", "reason": reason}


def consent_valid(db, led, c, doc_no, org_role):
    """A consent counts only if (1) its CONSENT_GRANT transaction is on the ledger for this document and organisation,
    (2) it has not expired (expiry is read from the chain, so editing the DB row cannot extend it) and
    (3) no CONSENT_REVOKE for it exists on the chain."""
    if not c or c["status"] != "active":
        return False
    tx = led.find_tx(c["block_index"], "CONSENT_GRANT", doc_no)
    if not tx or tx["data"]["org_role"] != org_role:
        return False
    exp = tx["data"].get("expires_at")
    if exp and exp < audit.now_iso():
        return False
    return not any(r["tx"]["data"].get("consent_block") == c["block_index"] and r["tx"]["data"]["org_role"] == org_role
                   for r in led.find_all("CONSENT_REVOKE", doc_no))


def has_active_share(db, led, user, doc_id):
    d = db.execute("SELECT doc_no FROM documents WHERE id=?", (doc_id,)).fetchone()
    if not d:
        return False
    for r in db.execute("SELECT c.* FROM share_requests s JOIN consents c ON c.id=s.consent_id WHERE s.doc_id=? AND s.org_role=? AND s.status='approved'",
                        (doc_id, user["role"])).fetchall():
        if consent_valid(db, led, r, d["doc_no"], user["role"]):
            return True
    return False


def shared_doc_ids(db, led, user):
    return [d["id"] for d in db.execute("SELECT DISTINCT d.id FROM documents d JOIN share_requests s ON s.doc_id=d.id WHERE s.org_role=? AND s.status='approved'", (user["role"],)).fetchall()
            if has_active_share(db, led, user, d["id"])]
