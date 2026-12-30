"""Multi-node network endpoints: /api/node/*  (peer-signed endpoints + administrator controls)."""
from functools import wraps
import sqlite3
from flask import Blueprint, g, request, current_app
from . import audit, get_ledger, get_net
from .auth import login_required
from .db import get_db
from .network import check_peer_headers
from .util import ok, err, body, rd, qint

bp = Blueprint("node", __name__)


def _first_use(nid, nonce, expires):
    """Replay cache shared by every worker (SQLite): True only the first time this node presents this nonce."""
    import time as _t
    db = get_db()
    db.execute("DELETE FROM node_nonces WHERE exp<?", (_t.time(),))
    try:
        db.execute("INSERT INTO node_nonces(nid,nonce,exp) VALUES(?,?,?)", (nid, nonce, expires))
        db.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def peer_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        nid = check_peer_headers(request.headers, request.method, request.path, get_ledger().validator_set(),
                                 request.get_json(silent=True) if request.data else None, _first_use)
        if not nid:
            return err("peer authentication failed: signed request from an authorised validator node required", 401)
        g.peer_id = nid
        return fn(*a, **kw)
    return w


@bp.get("/node/info")
def info():
    led = get_ledger()
    last = led.latest()
    gen = led.get(0)["txs"][0]["data"]
    names = {v["node_id"]: v["name"] for v in gen.get("validators", [])}
    for r in get_db().execute("SELECT txs FROM blocks WHERE txs LIKE '%VALIDATOR_ADD%'").fetchall():
        import json
        for t in json.loads(r["txs"]):
            if t["type"] == "VALIDATOR_ADD":
                names[t["data"]["node_id"]] = t["data"].get("name", "")
    vs = led.validator_set()
    return ok({"node_id": current_app.config["NODE_ID"], "name": current_app.config["JL"].NODE_NAME, "network": gen.get("network"),
               "height": led.height(), "head_hash": last["hash"], "genesis_hash": led.get(0)["hash"], "is_validator": current_app.config["NODE_ID"] in vs,
               "validators": [{"node_id": v, "name": names.get(v, "")} for v in sorted(vs)]})


@bp.get("/node/blocks")
@peer_required
def blocks():
    return ok({"blocks": get_ledger().blocks_from(qint("from", 0, 0, 10_000_000), qint("limit", 200, 1, 200))})


@bp.get("/node/lookup")
@peer_required
def lookup():
    return ok({"matches": get_ledger().find_by_sha((request.args.get("sha") or "").lower())})


@bp.post("/node/receive")
@peer_required
def receive():
    led = get_ledger()
    blk = body().get("block")
    if not isinstance(blk, dict):
        return err("block required")
    try:
        done, why = led.try_append_block(blk)
    except (KeyError, TypeError):
        return err("malformed block", 400)
    if done:
        audit.log(get_db(), None, "BLOCK_REPLICATED", f"#{blk['index']} from {g.peer_id[:8]}", username="node:" + g.peer_id[:8])
    return ok({"status": "accepted" if done else why.split(":")[0], "detail": why, "height": led.height()})


# ---------------------------------------------------------------- administrator controls
@bp.get("/node/peers")
@login_required("node.manage")
def peers():
    return ok(get_net().peers())


@bp.post("/node/peers")
@login_required("node.manage")
def add_peer():
    b = body()
    url = (b.get("url") or "").strip().rstrip("/")
    if not url.startswith(("http://", "https://")) or len(url) > 300:
        return err("peer url must start with http:// or https://")
    st, d = get_net().transport(url, "GET", "/api/node/info", {}, None)
    if st != 200:
        return err(f"peer unreachable or not a Justice Ledger node (HTTP {st})", 502)
    if d.get("genesis_hash") != get_ledger().get(0)["hash"]:
        return err("peer belongs to a different network (genesis block differs)", 409)
    db = get_db()
    if db.execute("SELECT 1 FROM peers WHERE url=?", (url,)).fetchone():
        return err("peer already registered", 409)
    db.execute("INSERT INTO peers(url,name,node_id,created_at) VALUES(?,?,?,?)", (url, str(b.get("name") or d.get("name", ""))[:100], str(d.get("node_id", ""))[:80], audit.now_iso()))
    audit.log(db, g.user, "PEER_ADDED", url)
    return ok(rd(db.execute("SELECT * FROM peers WHERE url=?", (url,)).fetchone()), 201)


@bp.delete("/node/peers/<int:pid>")
@login_required("node.manage")
def del_peer(pid):
    get_db().execute("DELETE FROM peers WHERE id=?", (pid,))
    audit.log(get_db(), g.user, "PEER_REMOVED", str(pid))
    return ok({"removed": True})


@bp.post("/node/validators")
@login_required("node.manage")
def add_validator():
    b = body()
    nid = (b.get("node_id") or "").strip().lower()
    if len(nid) != 64 or any(c not in "0123456789abcdef" for c in nid):
        return err("node_id must be a 64-character hex Ed25519 public key (shown at /api/node/info of the new node)")
    led = get_ledger()
    if nid in led.validator_set():
        return err("already a validator", 409)
    rec = led.record("VALIDATOR_ADD", nid[:16], {"node_id": nid, "name": b.get("name", "")}, actor=g.user["username"])
    audit.log(get_db(), g.user, "VALIDATOR_ADDED", f"{b.get('name', '')} {nid[:16]} block={rec['block_index']}")
    return ok(rec, 201)


@bp.post("/node/validators/remove")
@login_required("node.manage")
def remove_validator():
    nid = (body().get("node_id") or "").strip().lower()
    led = get_ledger()
    if nid not in led.validator_set():
        return err("not a validator", 404)
    if nid == current_app.config["NODE_ID"]:
        return err("a node cannot remove itself", 400)
    rec = led.record("VALIDATOR_REMOVE", nid[:16], {"node_id": nid}, actor=g.user["username"])
    audit.log(get_db(), g.user, "VALIDATOR_REMOVED", nid[:16])
    return ok(rec)


@bp.post("/node/sync")
@login_required("node.manage")
def sync():
    """Pull + adopt a longer valid chain from peers (same logic as heal, kept as a separate verb for clarity)."""
    res = get_net().heal()
    audit.log(get_db(), g.user, "NODE_SYNC", res["action"])
    return ok(res)


@bp.get("/node/audit")
@login_required("node.manage")
def node_audit():
    return ok(get_net().audit())


@bp.post("/node/heal")
@login_required("node.manage")
def heal():
    res = get_net().heal()
    audit.log(get_db(), g.user, "NODE_HEAL", f"{res['action']}: {res.get('reason', '')}")
    return ok(res)
