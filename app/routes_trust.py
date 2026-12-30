"""Phases 6-8 - Verification & Secure Sharing, ledger explorer, audit, reports & analytics, AI endpoints."""
import csv, io, os
from flask import Blueprint, g, request, Response, current_app
from datetime import datetime, timedelta, timezone
from . import access, audit, ai, contracts, interop, get_ledger, get_net
from .auth import login_required, can, current_user
from .blockchain import sha256_hex
from .config import ORG_ROLES
from .db import get_db, get_setting
from .services import verify_version, vault, consent_valid
from .util import ok, err, body, rd, rds, clean, qint

bp = Blueprint("trust", __name__)


# =============================================================== verification (public - the QR target)
def _resolve_public(db, ref):
    """Returns (document, caller_may_see_internal_number). Anonymous callers need the secret public reference from the QR code or
    link. The sequential DOC number only works for a signed-in person who is allowed to see that document, so the number space
    cannot be walked to count documents or collect their hashes."""
    ref = str(ref or "").strip()[:64]
    d = db.execute("SELECT * FROM documents WHERE public_ref=?", (ref.lower(),)).fetchone()
    if d:
        return d, False
    u = current_user()
    if u:
        from .routes_core import _can_view_doc
        d = db.execute("SELECT * FROM documents WHERE doc_no=?", (ref.upper(),)).fetchone()
        if d and _can_view_doc(db, u, d):
            return d, True
    return None, False


@bp.get("/verify/<doc_no>")
def verify_doc(doc_no):
    db, led = get_db(), get_ledger()
    d, internal = _resolve_public(db, doc_no)
    if not d or not d["current_version"]:
        return err("no such registered document", 404, authentic=False)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
    res = verify_version(db, led, v)
    chain = led.validate()
    blk = led.get(v["block_index"])
    prefix = (request.args.get("h") or "").lower()
    authentic = res["ok"] and chain["valid"] and (not prefix or v["sha256"].startswith(prefix))
    if not res["ok"]:
        audit.log(db, None, "TAMPER_DETECTED", f"{d['doc_no']} (public verify): {res['reason']}")
    # peer lookups make outbound requests, so anonymous callers may not trigger them (amplification / SSRF-adjacent abuse)
    witnesses = get_net().lookup_sha(v["sha256"]) if request.args.get("network") and current_user() else None
    return ok({"witnesses": witnesses, "network_confirmed": (bool(witnesses) and all(w["found"] for w in witnesses)) if witnesses is not None else None,
               "authentic": authentic, "public_ref": d["public_ref"], "version": d["current_version"],
               "ownership_status": access.ownership_status(db, d),
               **({"doc_no": d["doc_no"]} if internal else {}),
               "sha256": v["sha256"], "registered_at": v["created_at"], "block_index": v["block_index"],
               "block_hash": blk["hash"] if blk else None, "chain_valid": chain["valid"], "check": res,
               "qr_hash_match": (v["sha256"].startswith(prefix) if prefix else None)})


@bp.post("/verify/upload")
def verify_upload():
    """Verify a file a person holds: does its SHA-256 match a hash registered on the ledger?"""
    cap = int(os.environ.get("JL_VERIFY_MAX_MB", 10)) * 1024 * 1024         # anonymous endpoint: much smaller than the signed-in upload limit
    if (request.content_length or 0) > cap + 64 * 1024:
        return err(f"file too large for public verification (limit {cap // 1048576} MB)", 413)
    file = request.files.get("file")
    if not file:
        return err("'file' required")
    data = file.read(cap + 1)
    if len(data) > cap:
        return err(f"file too large for public verification (limit {cap // 1048576} MB)", 413)
    db, led = get_db(), get_ledger()
    sha = sha256_hex(data)
    rows = db.execute("SELECT v.*, d.doc_no, d.public_ref, d.current_version cv FROM doc_versions v JOIN documents d ON d.id=v.doc_id WHERE v.sha256=?", (sha,)).fetchall()
    for r in rows:
        tx = led.find_tx(r["block_index"], "DOC_VERSION")
        if tx and tx["data"]["sha256"] == sha:
            return ok({"authentic": True, "sha256": sha, "public_ref": r["public_ref"], "version": r["version"],
                       "is_current_version": r["version"] == r["cv"], "block_index": r["block_index"],
                       "message": "Hashes match the ledger record." + ("" if r["version"] == r["cv"] else " Note: this is an older version.")})
    claimed_doc, _ = _resolve_public(db, request.form.get("doc_no") or request.form.get("ref") or "")
    msg = "No registered document has this hash."
    if claimed_doc:
        msg = "File differs from every version registered for that reference - tampering detected."
        audit.log(db, None, "TAMPER_DETECTED", f"uploaded file claimed as {claimed_doc['doc_no']} does not match ledger")
    return ok({"authentic": False, "sha256": sha, "message": msg})


# =============================================================== consent & inter-organisation sharing (report s5.2.1)
@bp.post("/documents/<int:did>/consents")
@login_required("consent.manage")
def grant_consent(did):
    db, u = get_db(), g.user
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    org = body().get("org_role")
    if not d or (d["owner_id"] != u["id"] and not can(u, "*")):      # same answer for "missing" and "not yours": no existence oracle
        return err("document not found", 404)
    if org not in ORG_ROLES:
        return err(f"org_role in {sorted(ORG_ROLES)} required")
    if db.execute("SELECT 1 FROM consents WHERE doc_id=? AND org_role=? AND status='active'", (did, org)).fetchone():
        return err("active consent already exists", 409)
    pol = contracts.active(get_ledger(), "SHARE_POLICY")
    ttl = pol["params"].get("consent_ttl_days", 0) if pol else 0
    expires = (datetime.now(timezone.utc) + timedelta(days=ttl)).isoformat(timespec="seconds") if ttl else None
    rec = get_ledger().record("CONSENT_GRANT", d["doc_no"], {"doc_no": d["doc_no"], "org_role": org, "grantor": u["username"], "expires_at": expires}, actor=u["username"])
    cur = db.execute("INSERT INTO consents(doc_id,grantor_id,org_role,block_index,created_at,expires_at) VALUES(?,?,?,?,?,?)",
                     (did, u["id"], org, rec["block_index"], audit.now_iso(), expires))
    audit.log(db, u, "CONSENT_GRANTED", f"{d['doc_no']} -> {org} block={rec['block_index']}")
    return ok(rd(db.execute("SELECT * FROM consents WHERE id=?", (cur.lastrowid,)).fetchone()), 201)


@bp.delete("/consents/<int:cid>")
@login_required("consent.manage")
def revoke_consent(cid):
    db, u = get_db(), g.user
    c = db.execute("SELECT c.*, d.doc_no, d.owner_id FROM consents c JOIN documents d ON d.id=c.doc_id WHERE c.id=?", (cid,)).fetchone()
    if not c or c["status"] != "active":
        return err("active consent not found", 404)
    if c["grantor_id"] != u["id"] and not can(u, "*"):
        return err("only the grantor or an administrator can revoke", 403)
    get_ledger().record("CONSENT_REVOKE", c["doc_no"], {"doc_no": c["doc_no"], "org_role": c["org_role"], "consent_block": c["block_index"], "by": u["username"]}, actor=u["username"])
    db.execute("UPDATE consents SET status='revoked', revoked_at=? WHERE id=?", (audit.now_iso(), cid))
    audit.log(db, u, "CONSENT_REVOKED", f"{c['doc_no']} -> {c['org_role']}")
    return ok({"revoked": True})


@bp.get("/consents")
@login_required("consent.manage")
def list_consents():
    u = g.user
    sql, args = "SELECT c.*, d.doc_no, d.title FROM consents c JOIN documents d ON d.id=c.doc_id", []
    if not access.is_admin(u):
        sql += " WHERE d.owner_id=? OR c.grantor_id=?"; args = [u["id"], u["id"]]
    return ok(rds(get_db().execute(sql + " ORDER BY c.id DESC", args).fetchall()))


def _active_consent(db, led, doc, org_role):
    """Consent counts only if valid on the ledger (see services.consent_valid)."""
    c = db.execute("SELECT * FROM consents WHERE doc_id=? AND org_role=? AND status='active' ORDER BY id DESC", (doc["id"], org_role)).fetchone()
    return c if consent_valid(db, led, c, doc["doc_no"], org_role) else None


@bp.post("/share/requests")
@login_required("share.request")
def share_request():
    db, led, u = get_db(), get_ledger(), g.user
    b = body()
    did = b.get("doc_id") if isinstance(b.get("doc_id"), int) and not isinstance(b.get("doc_id"), bool) else -1
    d = db.execute("SELECT * FROM documents WHERE id=? OR doc_no=?", (did, str(b.get("doc_no") or "")[:40].upper())).fetchone()
    if not d or d["status"] != "Verified":
        return err("verified document not found", 404)
    c = _active_consent(db, led, d, u["role"])
    status = "pending" if c else "consent_required"   # step 9 of the flow: ask the owner for additional consent
    decided_by = None
    if contracts.active(led, "SHARE_POLICY"):          # a deployed smart contract evaluates the request deterministically
        today = audit.now_iso()[:10]
        ctx = {"doc_status": d["status"], "org_role": u["role"], "has_consent": bool(c),
               "consent_expires_at": (led.find_tx(c["block_index"], "CONSENT_GRANT", d["doc_no"])["data"].get("expires_at") if c else None),
               "now": audit.now_iso(), "requests_today": db.execute("SELECT COUNT(*) FROM share_requests WHERE org_role=? AND created_at>=?", (u["role"], today)).fetchone()[0]}
        res = contracts.execute(led, "SHARE_POLICY", ctx, actor="contract:SHARE_POLICY")
        if res["decision"] == "approve":
            status, decided_by = "approved", 0
            led.record("SHARE_DECISION", d["doc_no"], {"doc_no": d["doc_no"], "org_role": u["role"], "decision": "approved", "admin": "contract:SHARE_POLICY", "exec_block": res["exec_block"]}, actor="contract:SHARE_POLICY")
        elif res["decision"] == "deny":
            status = "consent_required" if res["reason"] == "consent_required" else "rejected"
    cur = db.execute("INSERT INTO share_requests(doc_id,requester_id,org_role,reason,status,consent_id,decided_by,created_at,decided_at) VALUES(?,?,?,?,?,?,?,?,?)",
                     (d["id"], u["id"], u["role"], clean(b.get("reason"), "reason", 500), status, c["id"] if c and status in ("pending", "approved") else None,
                      decided_by, audit.now_iso(), audit.now_iso() if decided_by is not None else None))
    audit.log(db, u, "SHARE_REQUESTED", f"{d['doc_no']} status={status}")
    if status in ("approved", "rejected"):                 # decided automatically by the smart contract
        interop.notify("share.decided", {"doc_no": d["doc_no"], "org_role": u["role"], "decision": status, "by": "contract:SHARE_POLICY"})
    row = rd(db.execute("SELECT * FROM share_requests WHERE id=?", (cur.lastrowid,)).fetchone())
    if contracts.active(led, "SHARE_POLICY"):
        row["contract"] = {"decision": res["decision"], "reason": res["reason"], "exec_block": res["exec_block"]}
    return ok(row, 201)


@bp.get("/share/requests")
@login_required()
def list_share_requests():
    db, u = get_db(), g.user
    base = "SELECT s.*, d.doc_no, d.title, r.username requester FROM share_requests s JOIN documents d ON d.id=s.doc_id JOIN users r ON r.id=s.requester_id"
    if can(u, "*"):
        rows = db.execute(base + " ORDER BY s.id DESC").fetchall()
    elif can(u, "consent.manage"):
        rows = db.execute(base + " WHERE d.owner_id=? ORDER BY s.id DESC", (u["id"],)).fetchall()
    else:
        rows = db.execute(base + " WHERE s.requester_id=? ORDER BY s.id DESC", (u["id"],)).fetchall()
    return ok(rds(rows))


@bp.post("/share/requests/<int:sid>/decide")
@login_required("share.decide")
def decide_share(sid):
    """Administrator validates the request against the consent recorded on the ledger (steps 4-6)."""
    db, led, u = get_db(), get_ledger(), g.user
    s = db.execute("SELECT * FROM share_requests WHERE id=?", (sid,)).fetchone()
    if not s or s["status"] not in ("pending", "consent_required"):
        return err("open request not found", 404)
    d = db.execute("SELECT * FROM documents WHERE id=?", (s["doc_id"],)).fetchone()
    action = body().get("action", "validate")
    if action not in ("validate", "reject"):
        return err("action must be validate | reject")
    c = _active_consent(db, led, d, s["org_role"]) if action == "validate" else None
    if action == "validate" and not c:
        db.execute("UPDATE share_requests SET status='consent_required' WHERE id=?", (sid,))
        return err("no valid on-chain consent for this organisation - the owner must grant consent first", 409)
    if c:
        pol = contracts.active(led, "SHARE_POLICY")
        need = pol["params"].get("required_approvals", 1) if pol else 1
        if need > 1:                                     # approvals are counted on the chain, one per distinct administrator
            ref = f"SR-{sid}"
            have = {a["tx"]["data"]["admin"] for a in led.find_all("SHARE_APPROVAL", ref)}
            if u["username"] in have:
                return err("you have already approved this request - another administrator must approve", 409)
            led.record("SHARE_APPROVAL", ref, {"doc_no": d["doc_no"], "org_role": s["org_role"], "admin": u["username"]}, actor=u["username"])
            have.add(u["username"])
            audit.log(db, u, "SHARE_APPROVAL", f"{d['doc_no']} {len(have)}/{need}")
            if len(have) < need:
                return ok({"status": "pending", "approvals": len(have), "required": need})
    status = "approved" if c else "rejected"
    led.record("SHARE_DECISION", d["doc_no"], {"doc_no": d["doc_no"], "org_role": s["org_role"], "decision": status, "admin": u["username"]}, actor=u["username"])
    db.execute("UPDATE share_requests SET status=?, consent_id=?, decided_by=?, decided_at=? WHERE id=?",
               (status, c["id"] if c else None, u["id"], audit.now_iso(), sid))
    audit.log(db, u, "SHARE_" + status.upper(), f"{d['doc_no']} -> {s['org_role']}")
    interop.notify("share.decided", {"doc_no": d["doc_no"], "org_role": s["org_role"], "decision": status})
    return ok({"status": status})


# =============================================================== ledger explorer
def _view_block(b, u):
    """The ledger is transparent for administrators. Everyone else gets the proof-relevant skeleton (hashes, links, tx type/ref,
    document hash) but not other people's usernames or file names, which sit inside the transactions."""
    if b is None or access.is_admin(u):
        return b
    out = dict(b)
    out["txs"] = [{"type": t["type"], "ref": t["ref"], "actor": t["actor"] if t["actor"] == u["username"] else "(hidden)",
                   "data": ({"sha256": t["data"]["sha256"]} if isinstance(t.get("data"), dict) and t["data"].get("sha256") else {})}
                  for t in b["txs"]]
    out["redacted"] = True
    return out


@bp.get("/chain")
@login_required()
def chain():
    led = get_ledger()
    limit, offset = qint("limit", 20, 1, 100), qint("offset", 0, 0, 10_000_000)     # a negative LIMIT in SQLite means "no limit"
    rows = get_db().execute("SELECT idx FROM blocks ORDER BY idx DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return ok({"height": led.height(), "blocks": [_view_block(led.get(r["idx"]), g.user) for r in rows]})


@bp.get("/chain/head")
def chain_head():
    """Public fingerprint of the ledger tip. Publish/print/e-mail it periodically (anchoring): if the chain is ever
    re-mined by someone with database access, the head hash no longer matches the anchored copy."""
    b = get_ledger().latest()
    return ok({"height": get_ledger().height(), "head_index": b["index"], "head_hash": b["hash"]})


@bp.get("/chain/validate")
@login_required()
def chain_validate():
    return ok(get_ledger().validate())


@bp.get("/chain/block/<int:i>")
@login_required()
def chain_block(i):
    b = get_ledger().get(i)
    return ok(_view_block(b, g.user)) if b else err("block not found", 404)


# =============================================================== audit & reports
@bp.get("/activity")
@login_required("audit.read")
def activity():
    limit = qint("limit", 100, 1, 500)
    return ok(rds(get_db().execute("SELECT id,ts,username,action,detail,ip,hash FROM activity ORDER BY id DESC LIMIT ?", (limit,)).fetchall()))


@bp.get("/activity/verify")
@login_required("audit.read")
def activity_verify():
    return ok(audit.verify(get_db()))


def _count(db, table, col, where="1=1", args=()):
    if table not in ("documents", "cases", "hearings", "evidence") or col not in ("status", "category"):
        raise ValueError("identifier not allowed")                  # identifiers are constants; never request data
    return {r[0] or "-": r[1] for r in db.execute(f"SELECT {col}, COUNT(*) FROM {table} WHERE {where} GROUP BY {col}", list(args)).fetchall()}   # nosec B608


@bp.get("/reports/summary")
@login_required("report.read")
def report_summary():
    db, u = get_db(), g.user
    cc, ca = access.case_clause(u, "cases")
    ec, ea = access.evidence_clause(u, "evidence")
    dw, da = ("1=1", []) if access.is_admin(u) else ("owner_id=?", [u["id"]])
    hw = f"case_id IN (SELECT id FROM cases WHERE {cc})"        # nosec B608
    return ok({"documents_by_status": _count(db, "documents", "status", dw, da), "cases_by_status": _count(db, "cases", "status", cc, ca),
               "hearings_by_status": _count(db, "hearings", "status", hw, ca), "cases_by_category": _count(db, "cases", "category", cc, ca),
               "evidence_by_status": _count(db, "evidence", "status", ec, ea),
               "chain_height": get_ledger().height(), "generated_at": audit.now_iso()})


def _csv(name, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([("'" + str(c) if str(c)[:1] in ("=", "+", "-", "@", "\t", "\r") else c) for c in r])  # neutralise spreadsheet formula injection
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})


@bp.get("/reports/cases.csv")
@login_required("report.read")
def cases_csv():
    cc, ca = access.case_clause(g.user, "cases")
    rows = get_db().execute("SELECT case_no,title,category,status,court,created_at FROM cases WHERE " + cc + " ORDER BY id", ca).fetchall()   # nosec B608
    return _csv("cases.csv", ["case_no", "title", "category", "status", "court", "created_at"], [tuple(r) for r in rows])


@bp.get("/reports/documents.csv")
@login_required("report.read")
def documents_csv():
    own, args = ("", []) if access.is_admin(g.user) else (" WHERE d.owner_id=?", [g.user["id"]])
    rows = get_db().execute("SELECT d.doc_no,d.title,d.doc_type,d.status,d.current_version,v.sha256,v.block_index FROM documents d LEFT JOIN doc_versions v ON v.doc_id=d.id AND v.version=d.current_version" + own + " ORDER BY d.id", args).fetchall()   # nosec B608
    return _csv("documents.csv", ["doc_no", "title", "type", "status", "version", "sha256", "block"], [tuple(r) for r in rows])


# =============================================================== AI layer
@bp.post("/ai/screen")
@login_required("doc.write")
def ai_screen():
    f = request.files.get("file")
    if not f:
        return err("'file' required")
    return ok(ai.screen_document(f.read(), f.filename, f.mimetype, get_setting(get_db(), "ai_reject_threshold")))


@bp.post("/ai/assistant")
@login_required("ai.use")
def ai_assistant():
    db, u, b = get_db(), g.user, body()
    action = b.get("action", "summarize")
    if action not in ("summarize", "explain", "ask") or (action == "ask" and not (b.get("question") or "").strip()):
        return err("action must be summarize | explain | ask (ask needs a question)")
    did = b.get("doc_id") if isinstance(b.get("doc_id"), int) and not isinstance(b.get("doc_id"), bool) else -1
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    from .routes_core import _can_view_doc
    if not d or not d["current_version"] or not _can_view_doc(db, u, d):
        return err("document not found or access not granted", 404)
    v = db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
    chk = verify_version(db, get_ledger(), v)
    if not chk["ok"]:
        return err("document failed integrity check; AI analysis refused", 409, verification=chk)
    text = ai.extract_text(vault().get(v["cid"]), v["filename"], v["mime"])
    get_ledger().record("ACCESS_LOG", d["doc_no"], {"action": "ai_" + action, "by": u["username"]}, actor=u["username"])
    audit.log(db, u, "AI_" + action.upper(), d["doc_no"])
    from .legal_i18n import LANGS
    lang = b.get("lang", "en")
    if lang not in LANGS:
        return err(f"lang must be one of {sorted(LANGS)}")
    from .grounded import clean_history
    question = (b.get("question") or "")[:500]
    out = ai.assist(current_app.config["JL"], action, text, question, lang, clean_history(b.get("history")))
    out["doc_no"] = d["doc_no"]
    if not text.strip():
        out["note"] = "No text could be extracted (scanned image?) - results are limited."
    return ok(out)


@bp.post("/ai/help")
@login_required()
def ai_help():
    """Floating-assistant 'how do I use the app' mode: grounded on a fixed help text, never on user data."""
    from .help_text import HELP
    from .grounded import clean_history
    from .legal_i18n import LANGS
    from . import grounded
    b = body()
    q = (b.get("question") or "").strip()[:500]
    lang = b.get("lang", "en")
    if not q or lang not in LANGS:
        return err("a question is required; lang must be one of " + ", ".join(sorted(LANGS)))
    out = grounded.answer(current_app.config["JL"], HELP, q, lang, clean_history(b.get("history")))
    return ok({**out, "engine": "help-text grounded (" + out["mode"] + ")", "disclaimer": ai.i18n.DISCLAIMER[lang]})
