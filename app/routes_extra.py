"""Proof packages, selective disclosure, search, data export and the pilot usability survey."""
import json, statistics
from flask import Blueprint, g, request, current_app
from . import access, audit, ai, get_ledger, proof, redaction
from .auth import login_required, can
from .db import get_db
from .services import vault, shared_doc_ids
from .storage import IntegrityError
from .util import ok, err, body, rd, rds, clean
from . import search as searchmod

bp = Blueprint("extra", __name__)


def _doc_for(db, user, did):
    from .routes_core import _can_view_doc
    d = db.execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    return d if d and d["current_version"] and _can_view_doc(db, user, d) else None


def _version(db, d, want):
    return db.execute("SELECT * FROM doc_versions WHERE doc_id=? AND version=?", (d["id"], int(want or d["current_version"]))).fetchone()


# =============================================================== blockchain proof package (portable, offline-verifiable)
@bp.get("/documents/<int:did>/proof")
@login_required()
def proof_package(did):
    db = get_db()
    d = _doc_for(db, g.user, did)
    v = _version(db, d, request.args.get("version")) if d else None
    if not v:
        return err("document or version not found", 404)
    pkg = proof.build_package(get_ledger(), d["doc_no"], v, current_app.config["GENESIS"].get("network"))
    if not pkg:
        return err("no ledger record for this version", 404)
    audit.log(db, g.user, "PROOF_EXPORT", f"{d['doc_no']} v{v['version']}")
    return ok(pkg)


@bp.post("/verify/package")
def verify_pkg():
    """Public convenience check of a proof or disclosure package against THIS node's validator list."""
    pkg = body().get("package") or {}
    vs = get_ledger().validator_set()
    res = proof.verify_disclosure_package(pkg, vs) if pkg.get("format") == redaction.FORMAT else proof.verify_package(pkg, None, vs)
    return ok(res)


# =============================================================== selective disclosure
def _chunks_and_secret(db, d, v):
    try:
        data = vault().get(v["cid"])
    except IntegrityError as e:
        raise ValueError(f"document failed integrity check: {e}")
    chunks = redaction.split_chunks(ai.extract_text(data, v["filename"], v["mime"]))
    if not v["redact_secret_enc"] or not v["content_root"]:
        raise ValueError("this version has no disclosure commitment (no extractable text, or uploaded before this feature)")
    secret = current_app.config["KEYRING"].unseal(bytes(v["redact_secret_enc"]))
    if redaction.root_of(redaction.leaves_of(secret, chunks)) != v["content_root"]:
        raise ValueError("document text no longer matches its on-chain content root")
    return chunks, secret


@bp.get("/documents/<int:did>/chunks")
@login_required("consent.manage")
def chunks(did):
    db = get_db()
    d = _doc_for(db, g.user, did)
    v = _version(db, d, request.args.get("version")) if d else None
    if not v:
        return err("document not found", 404)
    try:
        ch, _ = _chunks_and_secret(db, d, v)
    except ValueError as e:
        return err(str(e), 409)
    return ok({"doc_no": d["doc_no"], "version": v["version"], "content_root": v["content_root"], "chunks": [{"index": i, "text": t} for i, t in enumerate(ch)]})


@bp.post("/documents/<int:did>/disclose")
@login_required("consent.manage")
def disclose(did):
    db, u, b = get_db(), g.user, body()
    d = _doc_for(db, u, did)
    v = _version(db, d, b.get("version")) if d else None
    if not v:
        return err("document not found", 404)
    if d["owner_id"] != u["id"] and not can(u, "*"):
        return err("only the document owner or an administrator can disclose extracts", 403)
    try:
        ch, secret = _chunks_and_secret(db, d, v)
    except ValueError as e:
        return err(str(e), 409)
    idx = b.get("reveal")
    if not isinstance(idx, list) or not idx or not all(isinstance(i, int) and 0 <= i < len(ch) for i in idx):
        return err(f"'reveal' must be a non-empty list of line numbers between 0 and {len(ch) - 1}")
    led = get_ledger()
    base = proof.build_package(led, d["doc_no"], v, current_app.config["GENESIS"].get("network"))
    rec = led.record("DISCLOSURE", d["doc_no"], {"doc_no": d["doc_no"], "version": v["version"], "lines": sorted(set(idx)), "of": len(ch),
                                                "recipient": (b.get("recipient") or "")[:100], "purpose": (b.get("purpose") or "")[:200], "by": u["username"]}, actor=u["username"])
    audit.log(db, u, "DISCLOSURE", f"{d['doc_no']} lines={sorted(set(idx))} block={rec['block_index']}")
    return ok({"format": redaction.FORMAT, "doc_no": d["doc_no"], "version": v["version"], "sha256": v["sha256"], "content_root": v["content_root"],
               "chunk_count": len(ch), "revealed": redaction.reveal(secret, ch, idx), "proof_package": base,
               "disclosure_block": rec["block_index"], "recipient": b.get("recipient", ""), "purpose": b.get("purpose", "")})


@bp.post("/verify/disclosure")
def verify_disclosure():
    """Public: is this redacted extract genuine? Checks the Merkle paths AND that the root is the one on THIS ledger."""
    pkg = body().get("package") or {}
    db, led = get_db(), get_ledger()
    try:
        res = proof.verify_disclosure_package(pkg, led.validator_set())
        v = db.execute("SELECT v.* FROM doc_versions v JOIN documents d ON d.id=v.doc_id WHERE d.doc_no=? AND v.version=?", (pkg["doc_no"], pkg["version"])).fetchone()
        tx = led.find_tx(v["block_index"], "DOC_VERSION") if v else None
        here = bool(tx and tx["data"].get("content_root") == pkg["content_root"])
        res["checks"].append({"check": "content root is recorded on this node's own ledger", "ok": here, "detail": ""})
        res["valid"] = res["valid"] and here
    except (KeyError, TypeError):
        return err("malformed disclosure package", 400)
    return ok({**res, "revealed_lines": [{"index": r["index"], "text": r["text"]} for r in pkg.get("revealed", [])] if res["valid"] else []})


# =============================================================== search (concept-expanded TF-IDF over sealed text)
@bp.get("/search")
@login_required()
def search():
    q, u, db = (request.args.get("q") or "").strip(), g.user, get_db()
    if len(q) < 2 or len(q) > 200:
        return err("query must be 2-200 characters")
    ring, led = current_app.config["KEYRING"], get_ledger()
    corpus, meta = [], {}
    if can(u, "doc.read"):
        docs = db.execute("SELECT * FROM documents").fetchall() if access.is_admin(u) else \
            db.execute("SELECT * FROM documents WHERE owner_id=?", (u["id"],)).fetchall()
    else:
        ids = set(shared_doc_ids(db, led, u)) if can(u, "doc.shared") else set()
        docs = [d for d in db.execute("SELECT * FROM documents").fetchall() if d["id"] in ids]
    for d in docs:
        t = db.execute("SELECT text_enc FROM doc_text WHERE doc_id=? AND version=?", (d["id"], d["current_version"])).fetchone()
        try:
            text = ring.unseal(bytes(t["text_enc"])).decode() if t else ""
        except Exception:
            text = ""
        key = f"doc:{d['id']}"
        corpus.append((key, f"{d['doc_no']} {d['title']} {d['doc_type']}", text))
        meta[key] = {"kind": "document", "ref": d["doc_no"], "title": d["title"], "status": d["status"], "id": d["id"]}
    if can(u, "case.read"):
        cc, ca = access.case_clause(u)
        for c in db.execute("SELECT c.* FROM cases c WHERE " + cc, ca).fetchall():   # nosec B608
            key = f"case:{c['id']}"
            corpus.append((key, f"{c['case_no']} {c['title']} {c['category']} {c['court']}", ""))
            meta[key] = {"kind": "case", "ref": c["case_no"], "title": c["title"], "status": c["status"], "id": c["id"]}
    if can(u, "evidence.read"):
        ec, ea = access.evidence_clause(u)
        for e in db.execute("SELECT e.* FROM evidence e WHERE " + ec, ea).fetchall():   # nosec B608
            key = f"ev:{e['id']}"
            corpus.append((key, f"{e['ev_no']} {e['name']} {e['ev_type']}", e["notes"] or ""))
            meta[key] = {"kind": "evidence", "ref": e["ev_no"], "title": e["name"], "status": e["status"], "id": e["id"]}
    hits = searchmod.rank(q, corpus)
    audit.log(db, u, "SEARCH", q[:80])
    return ok({"query": q, "method": "TF-IDF + legal concept expansion (not neural embeddings)",
               "results": [{**meta[h["key"]], "score": h["score"], "snippet": h["snippet"], "matched": h["matched"]} for h in hits]})


# =============================================================== my data (privacy / data-protection support)
@bp.get("/me/export")
@login_required()
def export_me():
    db, u = get_db(), g.user
    prof = rd(db.execute("SELECT id,username,full_name,role,org,created_at,otp_enabled,sign_pub FROM users WHERE id=?", (u["id"],)).fetchone())
    return ok({"exported_at": audit.now_iso(), "profile": prof,
               "documents_owned": rds(db.execute("SELECT doc_no,title,doc_type,status,current_version,created_at FROM documents WHERE owner_id=?", (u["id"],)).fetchall()),
               "activity": rds(db.execute("SELECT ts,action,detail FROM activity WHERE user_id=? ORDER BY id", (u["id"],)).fetchall()),
               "consents_granted": rds(db.execute("SELECT doc_id,org_role,status,created_at,revoked_at FROM consents WHERE grantor_id=?", (u["id"],)).fetchall()),
               "note": "The blockchain stores only hashes, signatures and pseudonymous usernames - never document content - so records on it cannot reveal "
                       "personal data; it is append-only and cannot be erased, which is why content is kept off-chain."})


# =============================================================== pilot usability survey (System Usability Scale)
SUS_QUESTIONS = ["I think that I would like to use this system frequently.", "I found the system unnecessarily complex.",
                 "I thought the system was easy to use.", "I think that I would need the support of a technical person to use this system.",
                 "I found the various functions in this system were well integrated.", "I thought there was too much inconsistency in this system.",
                 "I would imagine that most people would learn to use this system very quickly.", "I found the system very cumbersome to use.",
                 "I felt very confident using the system.", "I needed to learn a lot of things before I could get going with this system."]


def sus_score(a):
    return round(sum((x - 1) if i % 2 == 0 else (5 - x) for i, x in enumerate(a)) * 2.5, 1)


@bp.get("/feedback/questions")
def sus_questions():
    return ok({"questions": SUS_QUESTIONS, "scale": "1 = strongly disagree ... 5 = strongly agree"})


@bp.post("/feedback")
@login_required()
def feedback():
    b = body()
    a = b.get("answers")
    if not (isinstance(a, list) and len(a) == 10 and all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 5 for x in a)):
        return err("answers must be 10 integers from 1 to 5 (System Usability Scale)")
    tasks = b.get("task_seconds") if isinstance(b.get("task_seconds"), dict) else {}
    tasks = {str(k)[:60]: float(v) for k, v in tasks.items() if isinstance(v, (int, float)) and 0 <= v < 36000}
    score = sus_score(a)
    get_db().execute("INSERT INTO feedback(user_id,sus_json,sus_score,comments,tasks_json,created_at) VALUES(?,?,?,?,?,?)",
                     (g.user["id"], json.dumps(a), score, clean(b.get("comments"), "comments", 1000), json.dumps(tasks), audit.now_iso()))
    audit.log(get_db(), g.user, "FEEDBACK_SUBMITTED", f"SUS={score}")
    return ok({"sus_score": score}, 201)


@bp.get("/feedback/summary")
@login_required("audit.read")                 # raw free-text comments from every user: administrators only
def feedback_summary():
    rows = get_db().execute("SELECT * FROM feedback ORDER BY id").fetchall()
    sc = [r["sus_score"] for r in rows]
    tasks = {}
    for r in rows:
        for k, v in json.loads(r["tasks_json"]).items():
            tasks.setdefault(k, []).append(v)
    mean = round(statistics.mean(sc), 1) if sc else None
    return ok({"responses": len(sc), "sus_mean": mean, "sus_median": statistics.median(sc) if sc else None, "sus_min": min(sc, default=None), "sus_max": max(sc, default=None),
               "interpretation": None if mean is None else ("above the 68-point industry average" if mean >= 68 else "below the 68-point industry average"),
               "task_seconds_median": {k: statistics.median(v) for k, v in tasks.items()},
               "comments": [r["comments"] for r in rows if r["comments"]][-20:],
               "caution": "With fewer than ~12 responses the mean is not statistically reliable."})
