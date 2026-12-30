"""WebAuthn / passkeys: real biometric or device-PIN login performed by the browser's platform authenticator
(Windows Hello, Touch ID / Face ID, Android biometrics) or a hardware security key. The server never sees the biometric -
only a signature over a one-time challenge. User verification (biometric/PIN) is REQUIRED, so a passkey counts as two factors.
Challenges are single-use and expire in 5 minutes."""
import json, os, secrets, time
from flask import Blueprint, g, request
from werkzeug.security import check_password_hash
from webauthn import (generate_registration_options, verify_registration_response, generate_authentication_options,
                      verify_authentication_response, options_to_json)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, UserVerificationRequirement, ResidentKeyRequirement,
                                      PublicKeyCredentialDescriptor)
from . import audit
from .auth import login_required
from .db import get_db
from .routes_auth import _session
from .util import ok, err, body

bp = Blueprint("webauthn", __name__)
TTL = 300


def _rp():
    host = request.host.split(":")[0]
    return os.environ.get("JL_RP_ID", host), os.environ.get("JL_ORIGIN", request.host_url.rstrip("/"))


def _new_challenge(db, kind, uid):
    cid, ch = secrets.token_urlsafe(16), secrets.token_bytes(32)
    db.execute("DELETE FROM webauthn_challenges WHERE expires < ?", (time.time(),))
    db.execute("INSERT INTO webauthn_challenges(id,challenge,user_id,kind,expires) VALUES(?,?,?,?,?)", (cid, ch, uid, kind, time.time() + TTL))
    return cid, ch


def _consume(db, cid, kind):
    """Single-use: the row is deleted whether or not verification then succeeds."""
    r = db.execute("SELECT * FROM webauthn_challenges WHERE id=? AND kind=?", (str(cid), kind)).fetchone()
    db.execute("DELETE FROM webauthn_challenges WHERE id=?", (str(cid),))
    return r if r and r["expires"] >= time.time() else None


@bp.post("/auth/webauthn/register/options")
@login_required()
def reg_options():
    db, u = get_db(), g.user
    if not check_password_hash(u["pw_hash"], body().get("password") if isinstance(body().get("password"), str) else ""):
        audit.log(db, u, "STEP_UP_FAILED", "passkey registration: password re-confirmation failed")
        return err("password confirmation required to add a passkey", 403)        # a stolen session token must not be able to add its own sign-in method
    rp_id, _ = _rp()
    have = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["cred_id"])) for c in db.execute("SELECT cred_id FROM webauthn_creds WHERE user_id=?", (u["id"],)).fetchall()]
    cid, ch = _new_challenge(db, "reg", u["id"])
    opts = generate_registration_options(rp_id=rp_id, rp_name="Justice Ledger", user_id=str(u["id"]).encode(), user_name=u["username"],
                                         user_display_name=u["full_name"], challenge=ch, exclude_credentials=have,
                                         authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.REQUIRED,
                                                                                                 resident_key=ResidentKeyRequirement.PREFERRED))
    return ok({"challenge_id": cid, "options": json.loads(options_to_json(opts))})


@bp.post("/auth/webauthn/register/verify")
@login_required()
def reg_verify():
    db, u, b = get_db(), g.user, body()
    ch = _consume(db, b.get("challenge_id"), "reg")
    if not ch or ch["user_id"] != u["id"]:
        return err("challenge expired or already used - start again", 400)
    rp_id, origin = _rp()
    try:
        v = verify_registration_response(credential=b.get("credential"), expected_challenge=ch["challenge"], expected_rp_id=rp_id,
                                         expected_origin=origin, require_user_verification=True)
    except Exception as e:
        audit.log(db, u, "PASSKEY_REGISTER_FAILED", type(e).__name__)
        return err("passkey registration could not be verified", 400)
    cred = bytes_to_base64url(v.credential_id)
    if db.execute("SELECT 1 FROM webauthn_creds WHERE cred_id=?", (cred,)).fetchone():
        return err("this passkey is already registered", 409)
    db.execute("INSERT INTO webauthn_creds(user_id,cred_id,public_key,sign_count,label,created_at) VALUES(?,?,?,?,?,?)",
               (u["id"], cred, v.credential_public_key, v.sign_count, (b.get("label") or "Passkey")[:40], audit.now_iso()))
    audit.log(db, u, "PASSKEY_REGISTERED", (b.get("label") or "Passkey")[:40])
    return ok({"registered": True}, 201)


@bp.post("/auth/webauthn/login/options")
def login_options():
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1", (body().get("username") or "",)).fetchone()
    creds = db.execute("SELECT cred_id FROM webauthn_creds WHERE user_id=?", (u["id"],)).fetchall() if u else []
    if not creds:
        return err("no passkey is registered for this account (or the username is unknown)", 404)
    rp_id, _ = _rp()
    cid, ch = _new_challenge(db, "auth", u["id"])
    opts = generate_authentication_options(rp_id=rp_id, challenge=ch, user_verification=UserVerificationRequirement.REQUIRED,
                                           allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["cred_id"])) for c in creds])
    return ok({"challenge_id": cid, "options": json.loads(options_to_json(opts))})


@bp.post("/auth/webauthn/login/verify")
def login_verify():
    db, b = get_db(), body()
    ch = _consume(db, b.get("challenge_id"), "auth")
    cred_in = b.get("credential") or {}
    row = db.execute("SELECT * FROM webauthn_creds WHERE cred_id=?", (str(cred_in.get("id", "")),)).fetchone()
    u = db.execute("SELECT * FROM users WHERE id=? AND active=1", (row["user_id"],)).fetchone() if row else None
    if not ch or not u or ch["user_id"] != u["id"]:
        audit.log(db, None, "LOGIN_FAILED", "passkey: bad/expired challenge or unknown credential", username="anonymous")
        return err("passkey sign-in failed", 401)
    rp_id, origin = _rp()
    try:
        v = verify_authentication_response(credential=cred_in, expected_challenge=ch["challenge"], expected_rp_id=rp_id, expected_origin=origin,
                                           credential_public_key=bytes(row["public_key"]), credential_current_sign_count=row["sign_count"],
                                           require_user_verification=True)
    except Exception as e:
        audit.log(db, u, "LOGIN_FAILED", "passkey verification failed: " + type(e).__name__)
        return err("passkey sign-in failed", 401)
    db.execute("UPDATE webauthn_creds SET sign_count=? WHERE id=?", (v.new_sign_count, row["id"]))
    audit.log(db, u, "LOGIN", "passkey (biometric/PIN verified)")
    return _session(u)


@bp.get("/auth/webauthn/credentials")
@login_required()
def list_creds():
    rows = get_db().execute("SELECT id,label,created_at,sign_count FROM webauthn_creds WHERE user_id=? ORDER BY id", (g.user["id"],)).fetchall()
    return ok([{k: r[k] for k in r.keys()} for r in rows])


@bp.delete("/auth/webauthn/credentials/<int:cid>")
@login_required()
def del_cred(cid):
    n = get_db().execute("DELETE FROM webauthn_creds WHERE id=? AND user_id=?", (cid, g.user["id"])).rowcount
    if n:
        audit.log(get_db(), g.user, "PASSKEY_REMOVED", str(cid))
    return ok({"removed": bool(n)}) if n else err("not found", 404)
