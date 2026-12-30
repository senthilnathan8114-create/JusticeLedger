"""Phase 4 - /api/auth/* and /api/users/* (Authentication & Access Control, User & System Administration)."""
import re, secrets
from datetime import datetime, timedelta, timezone
from flask import Blueprint, g, current_app
import pyotp
from werkzeug.security import generate_password_hash, check_password_hash
from . import audit, usersign, bootstrap, lockout
from .auth import (login_required, issue_token, read_token, password_problem, USERNAME_RE, qr_png_b64, dummy_password_check,
                   otp_check, seal_otp, revoke_sessions)
from .blockchain import sha256_hex
from .config import ROLES, DEFAULT_SETTINGS, SETTING_BOUNDS
from .db import get_db
from .util import ok, err, body, rd, clean, BadInput

bp = Blueprint("auth", __name__)


def _public(u):
    d = rd(u)
    for k in ("pw_hash", "otp_secret", "otp_pending", "otp_last_step", "tver", "qr_hash", "qr_expires", "failed_logins", "locked_until", "bio_pubkey", "sign_priv_enc"):
        d.pop(k, None)
    d["role_label"] = ROLES.get(d["role"], d["role"])
    return d


def _session(u):
    """Session for every non-portal sign-in route (password, OTP, QR, passkey). Administrators are refused here:
    they must use the separate admin portal, which issues the only token kind admin requests accept."""
    if u["role"] == "admin" and current_app.config["JL"].ADMIN_SEPARATE:
        audit.log(get_db(), u, "LOGIN_REFUSED", "administrator used a non-portal sign-in route")
        return err("administrator accounts sign in through the Administrator portal (open #/admin)", 403)
    return ok({"token": issue_token(u["id"]), "user": _public(u)})


def _count_failure(db, u):
    """One more failed credential: counted against this (account, address) pair and the account-wide total (see lockout.py)."""
    lockout.fail(db, u)


@bp.post("/auth/register")
def register():
    b = body()
    cfg, db = current_app.config["JL"], get_db()
    try:
        name, uname = clean(b.get("full_name"), "full name", 80, required=True), clean(b.get("username"), "username", 20, required=True)
    except BadInput as e:
        return err(str(e))
    pw = b.get("password") or ""
    if not USERNAME_RE.match(uname):
        return err("full name required; username must be 3-20 chars (letters, numbers, underscore)")
    bad = password_problem(pw, uname)
    if bad:
        return err(bad)
    first = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0
    if first and not (bootstrap.is_local_request() or bootstrap.check(cfg, b.get("bootstrap_code"))):
        audit.log(db, None, "BOOTSTRAP_REFUSED", "first-administrator registration from a non-local client without the bootstrap code")
        return err("this server has no administrator yet: create the first account from the server itself (http://localhost), "
                   "or supply the one-time bootstrap code from the server log (data/bootstrap.code)", 403)
    if db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (uname,)).fetchone():
        return err("username already taken", 409)
    cur = db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                     (uname, name, generate_password_hash(pw), "admin" if first else "member", audit.now_iso()))
    u = db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    usersign.ensure_keys(db, current_app.config["KEYRING"], u)
    audit.log(db, u, "REGISTER", f"role={u['role']}")
    if first:
        bootstrap.retire(cfg)
    return ok({"token": issue_token(u["id"], "admin" if u["role"] == "admin" else "session"), "user": _public(u),
               **({"note": "first account: administrator. Next time use the Administrator portal (#/admin)."} if u["role"] == "admin" else {})})


@bp.post("/auth/login")
def login():
    b = body()
    db = get_db()
    uname = b.get("username") if isinstance(b.get("username"), str) else ""
    pw = b.get("password") if isinstance(b.get("password"), str) else ""
    u = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (uname,)).fetchone()
    wait = lockout.retry_after(db, u) if u else 0
    if wait:
        return err("this location is temporarily locked out after repeated failed attempts - try again later", 429, retry_after=wait)
    if not u or not u["active"] or not check_password_hash(u["pw_hash"], pw):
        if not u:
            dummy_password_check(pw)                 # same work as a real check: no timing difference reveals unknown usernames
        else:
            _count_failure(db, u)
        audit.log(db, u, "LOGIN_FAILED", "bad credentials", username=uname[:40])
        return err("invalid username or password", 401)
    if u["role"] == "admin" and current_app.config["JL"].ADMIN_SEPARATE:
        audit.log(db, u, "LOGIN_REFUSED", "administrator used the normal sign-in page")
        return err("administrator accounts sign in through the Administrator portal (open #/admin)", 403)
    if u["otp_enabled"]:
        # counters are NOT cleared yet: otherwise an attacker who knows the password could re-enter it between code guesses
        # and never reach the lockout. They are cleared only when the second factor succeeds (otp_verify).
        return ok({"otp_required": True, "challenge": issue_token(u["id"], "otp")})
    lockout.succeed(db, u)
    audit.log(db, u, "LOGIN", "password")
    return _session(u)


@bp.post("/auth/otp/verify")
def otp_verify():
    b = body()
    uid = read_token(b.get("challenge", "") if isinstance(b.get("challenge"), str) else "", "otp")
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone() if uid else None
    wait = lockout.retry_after(db, u) if u else 0
    if wait:
        return err("this location is temporarily locked out after repeated failed attempts - try again later", 429, retry_after=wait)
    if not u or not otp_check(db, current_app.config["KEYRING"], u, b.get("code", "")):
        if u:
            _count_failure(db, u)                    # a 6-digit code must not be brute-forceable: failures lock the account
        audit.log(db, u, "LOGIN_FAILED", "bad otp")
        return err("invalid or expired OTP", 401)
    lockout.succeed(db, u)
    audit.log(db, u, "LOGIN", "password+otp")
    return _session(u)


@bp.put("/auth/profile")
@login_required()
def update_profile():
    """Edit own display details. Username and role are not editable here; changing the password needs the current one."""
    b, db, u = body(), get_db(), g.user
    try:
        name = clean(b.get("full_name") or u["full_name"], "name", 80, required=True)
        email, phone = clean(b.get("email"), "email", 190), clean(b.get("phone"), "phone", 20)
    except BadInput as e:
        return err(str(e))
    if len(name) < 2:
        return err("name must be 2-80 characters")
    if email and not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s]{2,}", email):
        return err("enter a valid email address")
    if phone and not re.fullmatch(r"\+?[0-9 \-]{7,15}", phone):
        return err("enter a valid phone number (7-15 digits)")
    changed, new_token = ["details"], None
    if b.get("new_password"):
        if not isinstance(b["new_password"], str) or not check_password_hash(u["pw_hash"], b.get("current_password") if isinstance(b.get("current_password"), str) else ""):
            return err("current password is wrong", 401)
        bad = password_problem(b["new_password"], u["username"])
        if bad:
            return err(bad)
        if check_password_hash(u["pw_hash"], b["new_password"]):
            return err("the new password must differ from the current one")
        db.execute("UPDATE users SET pw_hash=?, must_change=0 WHERE id=?", (generate_password_hash(b["new_password"]), u["id"]))
        revoke_sessions(db, u["id"])              # every other device/session is signed out; this one gets a fresh token below
        new_token = issue_token(u["id"], getattr(g, "token_kind", "session"))
        changed.append("password")
    db.execute("UPDATE users SET full_name=?, email=?, phone=? WHERE id=?", (name, email, phone, u["id"]))
    audit.log(db, u, "PROFILE_UPDATED", ",".join(changed))
    out = {"user": _public(db.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone())}
    if new_token:
        out["token"] = new_token
    return ok(out)


@bp.get("/auth/me")
@login_required()
def me():
    return ok({"user": _public(g.user)})


@bp.post("/auth/logout")
@login_required()
def logout():
    """Signs this account out everywhere: all tokens issued before now stop working (they are revocable, not just expiring)."""
    revoke_sessions(get_db(), g.user["id"])
    audit.log(get_db(), g.user, "LOGOUT")
    return ok({"ok": True})


def _step_up(db, u, b):
    """Re-confirm the password before a security-sensitive change, so a stolen session token alone cannot weaken the account."""
    wait = lockout.retry_after(db, u)
    if wait:
        return err("this location is temporarily locked out after repeated failed attempts - try again later", 429, retry_after=wait)
    if not check_password_hash(u["pw_hash"], b.get("password") if isinstance(b.get("password"), str) else ""):
        lockout.fail(db, u)                         # a stolen session token must not be able to guess the password through this door
        audit.log(db, u, "STEP_UP_FAILED", "password re-confirmation failed")
        return err("password confirmation required", 403)
    lockout.succeed(db, u)
    return None


# ---- OTP enrolment (the new secret stays PENDING until a correct code proves the user's app has it; the old one keeps working)
@bp.post("/auth/otp/setup")
@login_required()
def otp_setup():
    db, ring, b = get_db(), current_app.config["KEYRING"], body()
    bad = _step_up(db, g.user, b)
    if bad:
        return bad
    if g.user["otp_enabled"] and not otp_check(db, ring, g.user, b.get("code", ""), consume=False):
        return err("enter a current authenticator code to replace the existing authenticator", 403)
    secret = pyotp.random_base32()
    db.execute("UPDATE users SET otp_pending=? WHERE id=?", (seal_otp(ring, secret), g.user["id"]))
    uri = pyotp.TOTP(secret).provisioning_uri(g.user["username"], issuer_name="JusticeLedger")
    return ok({"secret": secret, "uri": uri, "qr_png_b64": qr_png_b64(uri)})


@bp.post("/auth/otp/enable")
@login_required()
def otp_enable():
    db, ring = get_db(), current_app.config["KEYRING"]
    u = db.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
    if not u["otp_pending"]:
        return err("start the authenticator setup first", 400)
    pending = ring.unseal(bytes(u["otp_pending"])).decode()
    if not otp_check(db, ring, u, body().get("code", ""), secret=pending):
        _count_failure(db, u)
        return err("code incorrect", 400)
    db.execute("UPDATE users SET otp_secret=?, otp_pending=NULL, otp_enabled=1 WHERE id=?", (u["otp_pending"], u["id"]))
    audit.log(db, u, "OTP_ENABLED")
    return ok({"otp_enabled": True})


# ---- QR login (admin issues a short-lived, single-use QR)
@bp.post("/users/<int:uid>/qr")
@login_required("user.manage")
def issue_qr(uid):
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        return err("user not found", 404)
    token = "JLQR-" + secrets.token_urlsafe(24)
    exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="seconds")
    db.execute("UPDATE users SET qr_hash=?, qr_expires=? WHERE id=?", (sha256_hex(token.encode()), exp, uid))
    audit.log(db, g.user, "QR_ISSUED", f"for={u['username']}")
    return ok({"token": token, "expires": exp, "qr_png_b64": qr_png_b64(token)})


@bp.post("/auth/qr-login")
def qr_login():
    token = (body().get("token") or "").strip()
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE qr_hash=? AND active=1", (sha256_hex(token.encode()),)).fetchone() if token else None
    if not u or not u["qr_expires"] or u["qr_expires"] < datetime.now(timezone.utc).isoformat(timespec="seconds"):
        audit.log(db, None, "LOGIN_FAILED", "bad/expired QR")
        return err("QR code invalid or expired", 401)
    db.execute("UPDATE users SET qr_hash=NULL, qr_expires=NULL WHERE id=?", (u["id"],))  # single use
    audit.log(db, u, "LOGIN", "qr")
    return _session(u)


# NOTE: the old "biometric" challenge/login endpoints (a bare ECDSA key registered with no re-authentication, replayable
# challenge) were removed in the security audit; WebAuthn passkeys (routes_webauthn.py) replace them.


# ---- User administration
@bp.get("/users")
@login_required("user.manage")
def users():
    return ok(rds_public(get_db().execute("SELECT * FROM users ORDER BY id").fetchall()))


def rds_public(rows):
    return [_public(r) for r in rows]


@bp.post("/users")
@login_required("user.manage")
def create_user():
    b = body()
    try:
        uname, full = clean(b.get("username"), "username", 20, required=True), clean(b.get("full_name"), "full name", 80, required=True)
        org = clean(b.get("org"), "org", 100)
    except BadInput as e:
        return err(str(e))
    pw, role = b.get("password") or "", b.get("role", "member")
    if not USERNAME_RE.match(uname) or not isinstance(role, str) or role not in ROLES:
        return err("valid full_name, username and role required")
    bad = password_problem(pw, uname)
    if bad:
        return err(bad)
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (uname,)).fetchone():
        return err("username already taken", 409)
    cur = db.execute("INSERT INTO users(username,full_name,pw_hash,role,org,created_at) VALUES(?,?,?,?,?,?)",
                     (uname, full, generate_password_hash(pw), role, org, audit.now_iso()))
    usersign.ensure_keys(db, current_app.config["KEYRING"], {"id": cur.lastrowid})
    audit.log(db, g.user, "USER_CREATED", f"{uname} role={role}")
    return ok(_public(db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()), 201)


@bp.post("/users/<int:uid>/reset")
@login_required("user.manage")
def reset_user(uid):
    """Account recovery (a lost password or lost authenticator used to be permanent). Issues a one-time temporary password, forces a
    change at next sign-in, removes the authenticator (it is re-enrolled at next sign-in), clears lockouts and signs every session out."""
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        return err("user not found", 404)
    if u["id"] == g.user["id"]:
        return err("use your profile page to change your own password")
    temp = secrets.token_urlsafe(12) + "aA1"
    db.execute("UPDATE users SET pw_hash=?, must_change=1, otp_enabled=0, otp_secret=NULL, otp_pending=NULL, otp_last_step=0, failed_logins=0, locked_until=0 WHERE id=?",
               (generate_password_hash(temp), uid))
    db.execute("DELETE FROM login_guard WHERE user_id=?", (uid,))
    revoke_sessions(db, uid)
    audit.log(db, g.user, "USER_RESET", f"{u['username']} password+authenticator reset by administrator")
    return ok({"username": u["username"], "temporary_password": temp, "note": "shown once - give it to the user through a trusted channel; they must change it at next sign-in"})


@bp.patch("/users/<int:uid>")
@login_required("user.manage")
def patch_user(uid):
    b, db = body(), get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        return err("user not found", 404)
    try:
        vals = {}
        if "role" in b:
            vals["role"] = clean(b["role"], "role", 30, required=True, choices=set(ROLES))
        if "org" in b:
            vals["org"] = clean(b["org"], "org", 100)
        if "full_name" in b:
            vals["full_name"] = clean(b["full_name"], "full name", 80, required=True)
        if "active" in b and not isinstance(b["active"], bool):
            raise BadInput("active must be true or false")
    except BadInput as e:
        return err(str(e))
    if uid == g.user["id"] and (b.get("active") is False or vals.get("role", "admin") != "admin"):
        return err("administrators cannot demote or deactivate themselves")
    for col, val in vals.items():                       # `col` comes from this fixed set of keys above, never from the request
        db.execute(f"UPDATE users SET {col}=? WHERE id=?", (val, uid))  # nosec B608
    if "active" in b:
        db.execute("UPDATE users SET active=? WHERE id=?", (1 if b["active"] else 0, uid))
    if "role" in vals or b.get("active") is False:
        revoke_sessions(db, uid)                        # a changed privilege level / deactivation takes effect immediately everywhere
    if b.get("unlock") is True:
        db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (uid,))
    audit.log(db, g.user, "USER_UPDATED", f"{u['username']} {sorted(b.keys())}")
    return ok(_public(db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()))


@bp.get("/settings")
@login_required("settings.manage")
def get_settings():
    return ok({r["key"]: r["value"] for r in get_db().execute("SELECT * FROM settings").fetchall()})


@bp.put("/settings")
@login_required("settings.manage")
def put_settings():
    db, b = get_db(), body()
    for k, v in b.items():
        if k not in DEFAULT_SETTINGS or isinstance(v, bool) or not str(v).isdigit():
            return err(f"invalid setting {k}")
        lo, hi = SETTING_BOUNDS[k]
        if not lo <= int(v) <= hi:
            return err(f"{k} must be between {lo} and {hi}")
    for k, v in b.items():
        db.execute("UPDATE settings SET value=? WHERE key=?", (str(int(v)), k))
    audit.log(db, g.user, "SETTINGS_UPDATED", ",".join(sorted(b)))
    return get_settings.__wrapped__()
