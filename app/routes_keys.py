"""Key management API (administrator only, sensitive actions re-ask for the password)."""
from flask import Blueprint, g, current_app
from werkzeug.security import check_password_hash
from . import audit, get_ledger, sealed
from .auth import login_required
from .db import get_db
from .keys import split_secret, KeyError_
from .services import vault
from .util import ok, err, body

bp = Blueprint("keys", __name__)


def _reauth():
    pw = body().get("password") or ""
    u = get_db().execute("SELECT pw_hash FROM users WHERE id=?", (g.user["id"],)).fetchone()
    if not check_password_hash(u["pw_hash"], pw):
        audit.log(get_db(), g.user, "KEY_ACTION_DENIED", "password re-confirmation failed")
        return err("password confirmation required for key operations", 403)


@bp.get("/keys/status")
@login_required("keys.manage")
def status():
    ring, db = current_app.config["KEYRING"], get_db()
    return ok({"current_version": ring.current_id, "versions_present": ring.key_ids(), "commitment": ring.commitment(),
               "vault_files_use_versions": sorted(vault().key_versions_in_use()), "search_index_uses_versions": sorted(sealed.versions_in_use(db, ring)),
               "storage_backend": vault().backend.name,
               "history": [{"block": h["block_index"], **h["tx"]["data"]} for h in get_ledger().find_all("KEY_ROTATION", "master-key")]})


@bp.post("/keys/rotate")
@login_required("keys.manage")
def rotate():
    bad = _reauth()
    if bad:
        return bad
    ring, db, v = current_app.config["KEYRING"], get_db(), vault()
    old = ring.current_id
    new = ring.rotate()
    n_files = v.rewrap_all()
    resealed = sealed.reseal_all(db, ring)          # search text, user signing keys, redaction secrets, webhook secrets
    n_text = sum(resealed.values())
    if v.key_versions_in_use() - {new} or sealed.versions_in_use(db, ring) - {new}:   # something still depends on the old key: keep it
        return err("rotation incomplete - old key retained", 500)
    ring.retire_all_but_current()
    rec = get_ledger().record("KEY_ROTATION", "master-key", {"from": old, "to": new, "commitment": ring.commitment(new), "rewrapped_files": n_files}, actor=g.user["username"])
    audit.log(db, g.user, "KEY_ROTATED", f"v{old}->v{new} files={n_files} block={rec['block_index']}")
    return ok({"old_version": old, "new_version": new, "rewrapped_files": n_files, "resealed_texts": n_text, "resealed": resealed, "block_index": rec["block_index"],
               "note": "File bytes and content addresses are unchanged; only the sealed data keys were re-wrapped."})


@bp.post("/keys/shares")
@login_required("keys.manage")
def shares():
    bad = _reauth()
    if bad:
        return bad
    b = body()
    ring = current_app.config["KEYRING"]
    try:
        n, k = int(b.get("shares", 5)), int(b.get("threshold", 3))
        if not (1 <= k <= n <= 20):
            raise ValueError("need 1 <= threshold <= shares <= 20")
        kid, key = ring.current()
        out = split_secret(key, n, k, kid)
    except (ValueError, TypeError, KeyError_) as e:
        return err(str(e))
    rec = get_ledger().record("KEY_SHARES_ISSUED", "master-key", {"version": kid, "shares": n, "threshold": k, "commitment": ring.commitment(kid)}, actor=g.user["username"])
    audit.log(get_db(), g.user, "KEY_SHARES_ISSUED", f"v{kid} {k}-of-{n} block={rec['block_index']}")
    return ok({"version": kid, "threshold": k, "shares": out, "commitment": ring.commitment(kid), "block_index": rec["block_index"],
               "warning": "These shares are shown ONCE. Give each to a different custodian; do not store them together."})
