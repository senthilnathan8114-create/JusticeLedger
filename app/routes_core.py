"""Phase 5 - Core Legal Engine: documents + versions, cases, hearings, evidence vault, dashboard."""
import io, re, secrets, time
from datetime import date
from flask import Blueprint, current_app, g, request, send_file
from . import audit, get_ledger, access
from .auth import (login_required, can, issue_token, read_token, qr_png_bytes, hash_evidence_key, check_evidence_key,
                   needs_rehash)
from .blockchain import sha256_hex
from .db import get_db, get_setting
from .services import store_version, verify_version, has_active_share, shared_doc_ids, next_no, vault
from .storage import IntegrityError
from .util import (ok, err, body, rd, rds, clean, qint, DOC_TYPES, EVIDENCE_TYPES, safe_filename, upload_mime, upload_problem)

bp = Blueprint("core", __name__)
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2})?$")
CASE_STATUSES = ("Active", "Pending", "Closed", "Archived", "On Hold", "Disposed")
HEARING_STATUSES = ("Scheduled", "Completed", "Adjourned", "Cancelled")


def fields():
    return request.form if request.mimetype == "multipart/form-data" else body()


# =============================================================== documents
def _doc_dict(db, d):
    out = rd(d)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
    if v:
        out.update(sha256=v["sha256"], cid=v["cid"], block_index=v["block_index"], filename=v["filename"], size=v["size"],
                   match_level=v["ai_score"])
    c = db.execute("SELECT case_no FROM cases WHERE id=?", (d["case_id"],)).fetchone() if d["case_id"] else None
    out["case_no"] = c["case_no"] if c else None
    out["ownership_status"] = access.ownership_status(db, d)
    out.pop("public_ref", None)                    # only delivered through the QR route, to people allowed to see the document
    return out


def _can_view_doc(db, user, doc):
    """Owner, administrator, or an organisation holding an active consent that was approved - never "any member"."""
    if user["role"] == "admin" or doc["owner_id"] == user["id"]:
        return True
    return can(user, "doc.shared") and has_active_share(db, get_ledger(), user, doc["id"])


@bp.get("/documents")
@login_required()
def list_documents():
    db, u = get_db(), g.user
    q, status, case_id = request.args.get("q", "").strip(), request.args.get("status"), request.args.get("case_id")
    sql, args = "SELECT * FROM documents WHERE 1=1", []
    if not can(u, "doc.read"):
        if not can(u, "doc.shared"):
            return err("forbidden", 403)
        ids = shared_doc_ids(db, get_ledger(), u)
        sql += " AND id IN (%s)" % (",".join("?" * len(ids)) or "NULL")
        args += ids
    elif not access.is_admin(u):
        sql += " AND owner_id=?"                                   # members see their own documents only
        args.append(u["id"])
    if q:
        sql += " AND (title LIKE ? OR doc_no LIKE ? OR doc_type LIKE ?)"
        args += [f"%{q}%"] * 3
    if status:
        sql += " AND status=?"; args.append(status)
    if case_id:
        sql += " AND case_id=?"; args.append(case_id)
    q = q[:100]
    return ok([_doc_dict(db, d) for d in db.execute(sql + " ORDER BY id DESC", args).fetchall()])


@bp.post("/documents")
@login_required("doc.write")
def create_document():
    if not get_ledger().can_write():
        return err("this node is a read-only replica (not an authorised validator); submit writes to a validator node", 503)
    f, db = fields(), get_db()
    file = request.files.get("file")
    title = (f.get("title") or (file.filename if file else "")).strip()
    if not file or not title:
        return err("multipart form with 'file' and 'title' required")
    case_id = f.get("case_id") or None
    if case_id and not (str(case_id).isdigit() and access.visible_case(db, g.user, int(case_id))):
        return err("case not found", 404)
    code, payload = create_document_record(db, g.user, file, title[:200], str(f.get("doc_type") or "General")[:60], case_id,
                                           ownership_form=f if current_app.config["JL"].OWNERSHIP_REQUIRED else None)
    return ok(payload, code)


def create_document_record(db, user, file, title, doc_type, case_id, ownership_form=None):
    """The single pipeline for new documents (web UI and e-filing API): create the record, screen, store, hash on chain."""
    cur = db.execute("INSERT INTO documents(title,doc_type,case_id,owner_id,status,created_at,public_ref) VALUES(?,?,?,?,?,?,?)",
                     (title, doc_type, case_id, user["id"], "Pending", audit.now_iso(), secrets.token_hex(10)))
    next_no(db, "documents", "doc_no", "DOC", cur.lastrowid)
    doc = db.execute("SELECT * FROM documents WHERE id=?", (cur.lastrowid,)).fetchone()
    code, payload = store_version(db, get_ledger(), user, doc, file.read(), file.filename, file.mimetype, ownership_form)
    if code in (409, 400, 401, 415, 429):  # duplicate: do not keep an empty shell document
        db.execute("DELETE FROM documents WHERE id=?", (doc["id"],))
    return code, payload


@bp.get("/documents/<int:did>")
@login_required()
def get_document(did):
    db = get_db()
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    if not d or not _can_view_doc(db, g.user, d):
        return err("document not found", 404)
    out = _doc_dict(db, d)
    out["versions"] = rds(db.execute("SELECT version,filename,size,sha256,block_index,ai_score,created_at,uploaded_by FROM doc_versions WHERE doc_id=? ORDER BY version DESC", (did,)).fetchall())
    out["consents"] = rds(db.execute("SELECT * FROM consents WHERE doc_id=?", (did,)).fetchall()) if can(g.user, "consent.manage") else []
    return ok(out)


@bp.post("/documents/<int:did>/versions")
@login_required("doc.write")
def new_version(did):
    if not get_ledger().can_write():
        return err("this node is a read-only replica (not an authorised validator); submit writes to a validator node", 503)
    db = get_db()
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    file = request.files.get("file")
    if not d or not access.owns_doc(g.user, d):            # only the owner may add versions (BOLA fix); others get the same 404
        return err("document not found", 404)
    if not file:
        return err("document and 'file' required", 400)
    code, payload = store_version(db, get_ledger(), g.user, d, file.read(), file.filename, file.mimetype,
                                  fields() if current_app.config["JL"].OWNERSHIP_REQUIRED else None)
    return ok(payload, code)


@bp.get("/documents/<int:did>/download")
@login_required()
def download(did):
    db, u = get_db(), g.user
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    if not d or not _can_view_doc(db, u, d):
        return err("document not found or access not granted", 404)
    ver = qint("version", d["current_version"], 1, 1_000_000)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (did, ver)).fetchone()
    if not v:
        return err("version not found", 404)
    chk = verify_version(db, get_ledger(), v)
    if not chk["ok"]:
        db.execute("UPDATE documents SET status='Tampered' WHERE id=?", (did,))
        audit.log(db, u, "TAMPER_DETECTED", f"{d['doc_no']} v{ver}: {chk['reason']}")
        from . import interop
        interop.notify("tamper.detected", {"doc_no": d["doc_no"], "version": ver, "reason": chk["reason"]})
        return err("integrity check failed - file does not match the ledger", 409, verification=chk)
    get_ledger().record("ACCESS_LOG", d["doc_no"], {"action": "download", "version": ver, "by": u["username"], "role": u["role"]}, actor=u["username"])
    audit.log(db, u, "DOC_DOWNLOAD", f"{d['doc_no']} v{ver}")
    return send_file(io.BytesIO(vault().get(v["cid"])), as_attachment=True, download_name=safe_filename(v["filename"] or f"{d['doc_no']}.bin"),
                     mimetype=upload_mime(v["filename"] or "", DOC_TYPES))   # always an attachment + nosniff, never rendered inline


@bp.get("/documents/<int:did>/qr")
@login_required("doc.read")
def doc_qr(did):
    """The QR carries the document's secret public reference, so only someone allowed to see the document may fetch it
    (it used to be public by sequential id, which would have let anyone harvest every reference)."""
    db = get_db()
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    if not d or not _can_view_doc(db, g.user, d):
        return err("document not found", 404)
    return send_file(io.BytesIO(qr_png_bytes(f"{request.host_url}#/verify/{d['public_ref']}")), mimetype="image/png")


# =============================================================== cases & hearings
def _case_no(db, rid):
    return next_no(db, "cases", "case_no", "CASE", rid)


@bp.get("/cases")
@login_required("case.read")
def list_cases():
    db = get_db()
    clause, args = access.case_clause(g.user)
    rows = db.execute("SELECT c.*, (SELECT COUNT(*) FROM documents d WHERE d.case_id=c.id) docs FROM cases c WHERE " + clause + " ORDER BY id DESC", args).fetchall()   # nosec B608
    return ok(rds(rows))


@bp.post("/cases")
@login_required("case.write")
def create_case():
    b, db = body(), get_db()
    title = clean(b.get("title"), "title", 200, required=True)
    category = clean(b.get("category"), "category", 60) or "Civil"
    status = clean(b.get("status"), "status", 30, choices=CASE_STATUSES) or "Active"
    cur = db.execute("INSERT INTO cases(case_no,title,category,status,court,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                     (f"TMP{secrets.token_hex(4)}", title, category, status,
                      clean(b.get("court"), "court", 120), g.user["id"], audit.now_iso()))
    no = _case_no(db, cur.lastrowid)
    audit.log(db, g.user, "CASE_CREATED", no)
    from . import interop
    interop.notify("case.created", {"case_no": no, "category": category})
    return ok(rd(db.execute("SELECT * FROM cases WHERE id=?", (cur.lastrowid,)).fetchone()), 201)


@bp.get("/cases/<int:cid>")
@login_required("case.read")
def get_case(cid):
    db = get_db()
    c = access.visible_case(db, g.user, cid)
    if not c:
        return err("case not found", 404)
    out = rd(c)
    out["hearings"] = rds(db.execute("SELECT * FROM hearings WHERE case_id=? ORDER BY hearing_date", (cid,)).fetchall())
    # documents and evidence inside a case are filtered per item - seeing the case never implies seeing everything filed in it
    out["documents"] = [_doc_dict(db, d) for d in db.execute("SELECT * FROM documents WHERE case_id=?", (cid,)).fetchall()
                        if _can_view_doc(db, g.user, d)]
    if can(g.user, "evidence.read"):
        ec, ea = access.evidence_clause(g.user)
        out["evidence"] = rds(db.execute("SELECT e.id,e.ev_no,e.name,e.ev_type,e.status FROM evidence e WHERE e.case_id=? AND " + ec, [cid, *ea]).fetchall())   # nosec B608
    return ok(out)


@bp.patch("/cases/<int:cid>")
@login_required("case.write")
def patch_case(cid):
    b, db = body(), get_db()
    c = access.visible_case(db, g.user, cid)
    if not c:
        return err("case not found", 404)
    if not access.can_edit_case(g.user, c):
        return err("only the case creator or an administrator can edit this case", 403)
    vals = {"title": clean(b["title"], "title", 200, required=True) if "title" in b else None,
            "category": clean(b["category"], "category", 60) if "category" in b else None,
            "status": clean(b["status"], "status", 30, choices=CASE_STATUSES, required=True) if "status" in b else None,
            "court": clean(b["court"], "court", 120) if "court" in b else None}
    for col in ("title", "category", "status", "court"):      # column names come from this fixed tuple, never from the request
        if col in b:
            db.execute(f"UPDATE cases SET {col}=? WHERE id=?", (vals[col], cid))   # nosec B608
    audit.log(db, g.user, "CASE_UPDATED", f"id={cid} {sorted(k for k in b if k in vals)}")
    return ok(rd(db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()))


@bp.get("/hearings")
@login_required("hearing.read")
def list_hearings():
    clause, args = access.case_clause(g.user)
    rows = get_db().execute("SELECT h.*, c.case_no FROM hearings h JOIN cases c ON c.id=h.case_id WHERE " + clause + " ORDER BY hearing_date", args).fetchall()   # nosec B608
    return ok(rds(rows))


@bp.post("/hearings")
@login_required("hearing.write")
def create_hearing():
    b, db = body(), get_db()
    cid = b.get("case_id")
    c = access.visible_case(db, g.user, cid) if isinstance(cid, int) and not isinstance(cid, bool) else None
    title = clean(b.get("title"), "title", 200, required=True)
    if not c or not DATE_RE.match(str(b.get("hearing_date", ""))):
        return err("valid case_id, title and hearing_date (YYYY-MM-DD[THH:MM]) required")
    cur = db.execute("INSERT INTO hearings(case_id,title,hearing_date,court,status,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                     (c["id"], title, b["hearing_date"], clean(b.get("court"), "court", 120) or c["court"], "Scheduled", g.user["id"], audit.now_iso()))
    audit.log(db, g.user, "HEARING_CREATED", f"{c['case_no']} {b['hearing_date']}")
    return ok(rd(db.execute("SELECT * FROM hearings WHERE id=?", (cur.lastrowid,)).fetchone()), 201)


@bp.patch("/hearings/<int:hid>")
@login_required("hearing.write")
def patch_hearing(hid):
    b, db = body(), get_db()
    h = db.execute("SELECT * FROM hearings WHERE id=?", (hid,)).fetchone()
    c = access.visible_case(db, g.user, h["case_id"]) if h else None
    if not h or not c:
        return err("hearing not found", 404)
    if not (access.can_edit_case(g.user, c) or h["created_by"] == g.user["id"]):
        return err("only the hearing creator, the case creator or an administrator can edit this hearing", 403)
    if "hearing_date" in b and not DATE_RE.match(str(b["hearing_date"])):
        return err("bad hearing_date")
    vals = {"title": clean(b["title"], "title", 200, required=True) if "title" in b else None,
            "hearing_date": b.get("hearing_date"),
            "court": clean(b["court"], "court", 120) if "court" in b else None,
            "status": clean(b["status"], "status", 30, choices=HEARING_STATUSES, required=True) if "status" in b else None}
    for col in ("title", "hearing_date", "court", "status"):
        if col in b:
            db.execute(f"UPDATE hearings SET {col}=? WHERE id=?", (vals[col], hid))   # nosec B608
    audit.log(db, g.user, "HEARING_UPDATED", f"id={hid}")
    return ok(rd(db.execute("SELECT * FROM hearings WHERE id=?", (hid,)).fetchone()))


# =============================================================== evidence vault
def _ev_public(e):
    d = rd(e)
    for k in ("key_hash", "key_salt"):
        d.pop(k, None)
    d["locked"] = e["locked_until"] > time.time()
    return d


@bp.get("/evidence")
@login_required("evidence.read")
def list_evidence():
    q = request.args.get("q", "").strip()[:100]
    ec, args = access.evidence_clause(g.user)
    sql = "SELECT e.* FROM evidence e WHERE " + ec
    if q:
        sql += " AND (e.name LIKE ? OR e.ev_no LIKE ? OR e.ev_type LIKE ?)"; args += [f"%{q}%"] * 3
    rows = get_db().execute(sql + " ORDER BY e.id DESC", args).fetchall()   # nosec B608
    out = []
    for e in rows:
        d = _ev_public(e)
        c = get_db().execute("SELECT case_no FROM cases WHERE id=?", (e["case_id"],)).fetchone() if e["case_id"] else None
        d["case_no"] = c["case_no"] if c else None
        out.append(d)
    return ok(out)


@bp.post("/evidence")
@login_required("evidence.write")
def create_evidence():
    if not get_ledger().can_write():
        return err("this node is a read-only replica (not an authorised validator); submit writes to a validator node", 503)
    f, db = fields(), get_db()
    name, key = clean(f.get("name"), "name", 200, required=True), str(f.get("key") or "")
    if len(key) < 4 or len(key) > 200:
        return err("an evidence key of 4-200 characters is required")
    case_id = f.get("case_id") or None
    if case_id and not (str(case_id).isdigit() and access.visible_case(db, g.user, int(case_id))):
        return err("case not found", 404)
    file = request.files.get("file")
    cid = sha = fname = None
    if file:
        bad = upload_problem(file.filename, EVIDENCE_TYPES)
        if bad:
            return err(bad, 415)
        data = file.read()
        sha, fname, cid = sha256_hex(data), safe_filename(file.filename), vault().put(data)
    salt = secrets.token_hex(16)
    cur = db.execute("INSERT INTO evidence(ev_no,name,ev_type,case_id,key_salt,key_hash,file_name,file_cid,file_sha256,notes,created_by,created_at,holder)"
                     " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (f"TMP{secrets.token_hex(4)}", name, clean(f.get("ev_type"), "ev_type", 60) or "Digital File", case_id, salt,
                      hash_evidence_key(salt, key), fname, cid, sha, clean(f.get("notes"), "notes", 2000),
                      g.user["id"], audit.now_iso(), g.user["username"]))
    ev_no = next_no(db, "evidence", "ev_no", "EV", cur.lastrowid)
    rec = get_ledger().record("EVIDENCE_REGISTER", ev_no, {"ev_no": ev_no, "name": name, "file_sha256": sha, "file_cid": cid,
                                                           "registered_by": g.user["username"]}, actor=g.user["username"])
    db.execute("UPDATE evidence SET block_index=? WHERE id=?", (rec["block_index"], cur.lastrowid))
    get_ledger().record("CUSTODY", ev_no, {"ev_no": ev_no, "action": "collected", "from": None, "to": g.user["username"], "note": "registered in vault"}, actor=g.user["username"])
    audit.log(db, g.user, "EVIDENCE_ADDED", f"{ev_no} block={rec['block_index']}")
    return ok(_ev_public(db.execute("SELECT * FROM evidence WHERE id=?", (cur.lastrowid,)).fetchone()), 201)


@bp.post("/evidence/<int:eid>/access")
@login_required("evidence.read")
def evidence_access(eid):
    db, u = get_db(), g.user
    e = access.visible_evidence(db, u, eid)
    if not e:
        return err("evidence not found", 404)
    now = time.time()
    if e["locked_until"] > now:
        return err("evidence item is locked after repeated wrong keys", 423, retry_after=int(e["locked_until"] - now) + 1)
    key = str(body().get("key") or "")
    good = check_evidence_key(e["key_salt"], key, e["key_hash"])
    if not good:
        n = e["failed_attempts"] + 1
        if n >= get_setting(db, "evidence_max_attempts"):
            lock = now + get_setting(db, "evidence_lock_seconds")
            db.execute("UPDATE evidence SET failed_attempts=0, locked_until=? WHERE id=?", (lock, eid))
            audit.log(db, u, "EVIDENCE_LOCKED", f"{e['ev_no']} locked after failed attempts")
            get_ledger().record("ACCESS_LOG", e["ev_no"], {"action": "locked", "by": u["username"]}, actor=u["username"])
            return err("wrong key - item is now locked", 423, retry_after=get_setting(db, "evidence_lock_seconds"))
        db.execute("UPDATE evidence SET failed_attempts=? WHERE id=?", (n, eid))
        audit.log(db, u, "EVIDENCE_KEY_FAILED", e["ev_no"])
        return err("wrong evidence key", 403, attempts_left=get_setting(db, "evidence_max_attempts") - n)
    db.execute("UPDATE evidence SET failed_attempts=0 WHERE id=?", (eid,))
    if needs_rehash(e["key_hash"]):                      # silently upgrade legacy salted-SHA-256 keys to scrypt on first good use
        db.execute("UPDATE evidence SET key_hash=? WHERE id=?", (hash_evidence_key(e["key_salt"], key), eid))
    out = _ev_public(e)
    if e["file_cid"]:  # integrity check against ledger
        tx = get_ledger().find_tx(e["block_index"], "EVIDENCE_REGISTER", e["ev_no"])
        try:
            intact = tx and sha256_hex(vault().get(e["file_cid"])) == tx["data"]["file_sha256"]
        except IntegrityError:
            intact = False
        out["integrity"] = "intact" if intact else "TAMPERED"
        if not intact:
            db.execute("UPDATE evidence SET status='Tampered' WHERE id=?", (eid,))
            audit.log(db, u, "TAMPER_DETECTED", e["ev_no"])
        out["download_token"] = issue_token(eid, f"ev{eid}") if intact else None
    get_ledger().record("ACCESS_LOG", e["ev_no"], {"action": "access", "by": u["username"]}, actor=u["username"])
    audit.log(db, u, "EVIDENCE_ACCESS", e["ev_no"])
    return ok(out)


@bp.get("/evidence/<int:eid>/file")
@login_required("evidence.read")
def evidence_file(eid):
    e = access.visible_evidence(get_db(), g.user, eid)
    if not e or not e["file_cid"] or read_token(request.args.get("t", ""), f"ev{eid}", 120) != eid:
        return err("access token missing or expired - open the item with its key first", 403)
    return send_file(io.BytesIO(vault().get(e["file_cid"])), as_attachment=True, download_name=safe_filename(e["file_name"] or e["ev_no"]),
                     mimetype=upload_mime(e["file_name"] or "", EVIDENCE_TYPES))


# ---- chain of custody: every hand-over is a ledger transaction; the chain is the source of truth
def _custody(ev_no):
    return [{"block_index": h["block_index"], "timestamp": h["tx"]["ts"], **{k: h["tx"]["data"][k] for k in ("action", "from", "to", "note")}}
            for h in get_ledger().find_all("CUSTODY", ev_no)]


@bp.get("/evidence/<int:eid>/custody")
@login_required("evidence.read")
def custody_history(eid):
    e = access.visible_evidence(get_db(), g.user, eid)
    if not e:
        return err("evidence not found", 404)
    hist = _custody(e["ev_no"])
    continuous = bool(hist) and hist[0]["from"] is None and all(hist[i]["from"] == hist[i - 1]["to"] for i in range(1, len(hist)))
    return ok({"ev_no": e["ev_no"], "history": hist, "continuous": continuous, "current_custodian": hist[-1]["to"] if hist else None})


@bp.post("/evidence/<int:eid>/custody")
@login_required("evidence.write")
def custody_transfer(eid):
    db, u, b = get_db(), g.user, body()
    e = access.visible_evidence(db, u, eid)
    if not e:
        return err("evidence not found", 404)
    hist = _custody(e["ev_no"])
    holder = hist[-1]["to"] if hist else None
    if holder != u["username"] and not can(u, "*"):
        return err(f"only the current custodian ({holder}) or an administrator can hand this item over", 403)
    to = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1", (b.get("to_username") or "",)).fetchone()
    if not to or not can(to, "evidence.read"):
        return err("recipient must be an active user with evidence access", 400)
    if to["username"] == holder:
        return err("item is already held by that user", 409)
    rec = get_ledger().record("CUSTODY", e["ev_no"], {"ev_no": e["ev_no"], "action": "transferred", "from": holder, "to": to["username"], "note": (b.get("note") or "")[:300]}, actor=u["username"])
    db.execute("UPDATE evidence SET holder=? WHERE id=?", (to["username"], eid))     # hand-over also moves read access
    audit.log(db, u, "CUSTODY_TRANSFER", f"{e['ev_no']} {holder}->{to['username']} block={rec['block_index']}")
    return ok({"block_index": rec["block_index"], "from": holder, "to": to["username"]}, 201)


# =============================================================== dashboard
@bp.get("/dashboard")
@login_required()
def dashboard():
    db, u = get_db(), g.user
    n = lambda sql, *a: db.execute(sql, a).fetchone()[0]          # nosec B608 - callers pass constant SQL text only
    today = date.today().isoformat()
    cc, ca = access.case_clause(u)
    ec, ea = access.evidence_clause(u)
    mine = "" if access.is_admin(u) else " WHERE owner_id=?"
    out = {"documents": n("SELECT COUNT(*) FROM documents" + mine, *([] if access.is_admin(u) else [u["id"]])) if can(u, "doc.read") else 0,
           "evidence": n("SELECT COUNT(*) FROM evidence e WHERE " + ec, *ea) if can(u, "evidence.read") else 0,
           "cases": n("SELECT COUNT(*) FROM cases c WHERE c.status='Active' AND " + cc, *ca) if can(u, "case.read") else 0,
           "hearings": n("SELECT COUNT(*) FROM hearings h JOIN cases c ON c.id=h.case_id WHERE h.status='Scheduled' AND " + cc, *ca) if can(u, "hearing.read") else 0,
           "upcoming": rds(db.execute("SELECT h.title,h.hearing_date,h.court,c.case_no FROM hearings h JOIN cases c ON c.id=h.case_id "
                                      "WHERE h.status='Scheduled' AND substr(h.hearing_date,1,10)>=? AND " + cc + " ORDER BY h.hearing_date LIMIT 5",
                                      [today, *ca]).fetchall()) if can(u, "hearing.read") else [],
           "chain_height": get_ledger().height()}
    q = "SELECT ts,username,action,detail FROM activity " + ("" if can(u, "*") else "WHERE user_id=? ") + "ORDER BY id DESC LIMIT 6"
    out["recent"] = rds(db.execute(q, () if can(u, "*") else (u["id"],)).fetchall())
    return ok(out)
