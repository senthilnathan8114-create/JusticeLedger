"""Phase 7 - tamper-evident activity log. Every row stores SHA-256(prev_hash + row fields), so editing or
deleting a row breaks the chain (the on-chain ACCESS_LOG complements this for sensitive reads)."""
from datetime import datetime, timezone
from flask import request
from .blockchain import sha256_hex, canon

GENESIS = "0" * 64


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _row_hash(prev, ts, uid, username, action, detail, ip):
    return sha256_hex(prev.encode() + canon([ts, uid, username, action, detail, ip]))


def log(db, user, action, detail="", username=None):
    last = db.execute("SELECT hash FROM activity ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    ts = now_iso()
    uid = user["id"] if user else None
    uname = username or (user["username"] if user else "anonymous")
    try:
        ip = request.remote_addr or ""
    except RuntimeError:
        ip = ""
    h = _row_hash(prev, ts, uid, uname, action, detail, ip)
    db.execute("INSERT INTO activity(ts,user_id,username,action,detail,ip,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)",
               (ts, uid, uname, action, detail, ip, prev, h))


def verify(db):
    prev, errors, n = GENESIS, [], 0
    for r in db.execute("SELECT * FROM activity ORDER BY id").fetchall():
        n += 1
        if r["prev_hash"] != prev:
            errors.append({"id": r["id"], "error": "chain link broken (row deleted or reordered)"})
        if _row_hash(r["prev_hash"], r["ts"], r["user_id"], r["username"], r["action"], r["detail"], r["ip"]) != r["hash"]:
            errors.append({"id": r["id"], "error": "row content altered"})
        prev = r["hash"]
    return {"valid": not errors, "rows": n, "errors": errors}
