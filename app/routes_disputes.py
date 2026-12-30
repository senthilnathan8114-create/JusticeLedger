"""Ownership disputes and registry verification.

The problem this solves: registration is first-come-first-served. Anyone who obtains a copy of a document can register it before
its real owner and become the recorded owner, and the real owner is then blocked as a "duplicate". A blockchain can prove WHEN a
file was registered and BY WHOM, never who rightfully owns it, so the fix is a process, not an algorithm:

  1. The second uploader is told the file is registered elsewhere (never which document or who) and may file a dispute.
     To do so they must hold the identical file (its hash is what finds the record), re-authenticate, and sign a declaration.
  2. The dispute is written to the ledger and the document shows ownership 'disputed' to everyone who verifies it.
  3. An administrator (the registry) examines the claimants, keeps the owner or transfers ownership, with a written reason that is
     also written to the ledger. Nothing is erased: the original registration and uploader signature stay in the history.
  4. For documents whose paper original an administrator has examined, ownership can be marked 'verified'.
"""
import json
from flask import Blueprint, current_app, g, request
from . import access, audit, get_ledger, ownership
from .auth import login_required
from .blockchain import sha256_hex
from .db import get_db
from .util import ok, err, body, clean, BadInput

bp = Blueprint("disputes", __name__)


def _fmt(db, r, viewer):
    d = db.execute("SELECT doc_no,title,owner_id FROM documents WHERE id=?", (r["doc_id"],)).fetchone()
    claimant = db.execute("SELECT username FROM users WHERE id=?", (r["claimant_id"],)).fetchone()
    owner = db.execute("SELECT username FROM users WHERE id=?", (d["owner_id"],)).fetchone() if d else None
    out = {"id": r["id"], "ref": f"DSP-{r['id']:04d}", "status": r["status"], "created_at": r["created_at"], "decided_at": r["decided_at"],
           "decision_note": r["decision_note"] if r["status"] != "Open" else None}
    if access.is_admin(viewer) or d["owner_id"] == viewer["id"]:         # the registry and the current owner see the substance
        out.update(doc_no=d["doc_no"], title=d["title"], claimant=claimant["username"] if claimant else None,
                   owner=owner["username"] if owner else None, statement=r["statement"])
    else:                                                                # the claimant sees only their own filing
        out.update(statement=r["statement"])
    return out


@bp.post("/disputes")
@login_required("doc.write")
def file_dispute():
    """multipart: file (the identical file you hold), statement, declare/password(/otp) as for an upload, optional issued_by/reference."""
    f, db, u = request.form, get_db(), g.user
    file = request.files.get("file")
    try:
        statement = clean(f.get("statement"), "statement", 2000, required=True)
    except BadInput as e:
        return err(str(e))
    if not file or len(statement) < 20:
        return err("attach the file you hold and explain your claim (at least 20 characters)")
    sha = sha256_hex(file.read())
    row = db.execute("SELECT d.* FROM doc_versions v JOIN documents d ON d.id=v.doc_id WHERE v.sha256=?", (sha,)).fetchone()
    if not row:
        return err("no registered document has this file - upload it normally instead", 404)
    if row["owner_id"] == u["id"]:
        return err("you are already the registered owner of this document", 409)
    if db.execute("SELECT 1 FROM ownership_disputes WHERE doc_id=? AND claimant_id=? AND status='Open'", (row["id"], u["id"])).fetchone():
        return err("you already have an open dispute for this document", 409)
    att, bad = ownership.attest(db, current_app.config["KEYRING"], u, f, sha)
    if bad:
        return err(bad[0], bad[1], ownership_required=True)
    cur = db.execute("INSERT INTO ownership_disputes(doc_id,claimant_id,statement,attestation,created_at) VALUES(?,?,?,?,?)",
                     (row["id"], u["id"], statement, json.dumps(att), audit.now_iso()))
    rec = get_ledger().record("OWNERSHIP_DISPUTE", row["doc_no"], {"dispute": cur.lastrowid, "claimant": u["username"], "sha256": sha,
                              "statement_sha256": sha256_hex(statement.encode()), "attestation": att}, actor=u["username"])
    db.execute("UPDATE ownership_disputes SET block_index=? WHERE id=?", (rec["block_index"], cur.lastrowid))
    audit.log(db, u, "OWNERSHIP_DISPUTE", f"DSP-{cur.lastrowid:04d} on {row['doc_no']}")
    return ok({"dispute_id": cur.lastrowid, "ref": f"DSP-{cur.lastrowid:04d}", "status": "Open", "block_index": rec["block_index"],
               "message": "Your signed claim is recorded on the ledger. The registry will review it."}, 201)


@bp.get("/disputes")
@login_required()
def list_disputes():
    db, u = get_db(), g.user
    sql, args = "SELECT x.* FROM ownership_disputes x JOIN documents d ON d.id=x.doc_id", []
    if not access.is_admin(u):
        sql += " WHERE x.claimant_id=? OR d.owner_id=?"; args = [u["id"], u["id"]]
    return ok([_fmt(db, r, u) for r in db.execute(sql + " ORDER BY x.id DESC LIMIT 200", args).fetchall()])


@bp.post("/disputes/<int:did>/resolve")
@login_required("*")
def resolve_dispute(did):
    """Administrator decision. decision = 'keep' (current owner stays) | 'transfer' (claimant becomes owner). A reason is required."""
    db, u, b = get_db(), g.user, body()
    r = db.execute("SELECT * FROM ownership_disputes WHERE id=?", (did,)).fetchone()
    if not r:
        return err("dispute not found", 404)
    if r["status"] != "Open":
        return err("this dispute is already decided", 409)
    try:
        note = clean(b.get("note"), "note", 1000, required=True)
        decision = clean(b.get("decision"), "decision", 20, required=True, choices=("keep", "transfer"))
    except BadInput as e:
        return err(str(e))
    d = db.execute("SELECT * FROM documents WHERE id=?", (r["doc_id"],)).fetchone()
    old, new = db.execute("SELECT username FROM users WHERE id=?", (d["owner_id"],)).fetchone()["username"], \
        db.execute("SELECT username FROM users WHERE id=?", (r["claimant_id"],)).fetchone()["username"]
    status = "Upheld" if decision == "transfer" else "Dismissed"
    rec = get_ledger().record("OWNERSHIP_DECISION", d["doc_no"], {"dispute": did, "decision": decision, "from_owner": old, "claimant": new,
                              "note": note, "decided_by": u["username"]}, actor=u["username"])
    if decision == "transfer":
        db.execute("UPDATE documents SET owner_id=?, ownership_verified_by=NULL, ownership_verified_at=NULL WHERE id=?", (r["claimant_id"], d["id"]))
        db.execute("UPDATE consents SET status='revoked', revoked_at=? WHERE doc_id=? AND status='active'", (audit.now_iso(), d["id"]))   # old owner's grants end
    db.execute("UPDATE ownership_disputes SET status=?, decided_by=?, decision_note=?, decided_at=? WHERE id=?",
               (status, u["id"], note, audit.now_iso(), did))
    audit.log(db, u, "OWNERSHIP_DECISION", f"DSP-{did:04d} {decision} on {d['doc_no']}")
    return ok({"status": status, "block_index": rec["block_index"], "owner": new if decision == "transfer" else old})


@bp.post("/documents/<int:did>/ownership/verify")
@login_required("*")
def verify_ownership(did):
    """The registry has examined the paper original / ID of the owner and says so, on the ledger."""
    db, u = get_db(), g.user
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    if not d:
        return err("document not found", 404)
    try:
        note = clean(body().get("note"), "note", 500, required=True)
    except BadInput as e:
        return err(str(e))
    if access.ownership_status(db, d) == "disputed":
        return err("resolve the open dispute first", 409)
    owner = db.execute("SELECT username FROM users WHERE id=?", (d["owner_id"],)).fetchone()["username"]
    rec = get_ledger().record("OWNERSHIP_VERIFIED", d["doc_no"], {"owner": owner, "verified_by": u["username"], "note": note}, actor=u["username"])
    db.execute("UPDATE documents SET ownership_verified_by=?, ownership_verified_at=? WHERE id=?", (u["id"], audit.now_iso(), did))
    audit.log(db, u, "OWNERSHIP_VERIFIED", d["doc_no"])
    return ok({"ownership_status": "verified", "block_index": rec["block_index"]})
