"""Separate Administrator portal sign-in.
 * Only accounts with the admin role can use it; the normal sign-in page refuses admins, and the API refuses any admin
   request that is not carrying an admin-portal token (see auth.login_required).
 * A second factor is MANDATORY: password, then a 6-digit authenticator code. An admin with no authenticator yet is walked
   through enrolling one (the code is confirmed before it is switched on) - so no admin session is ever password-only.
 * Admin tokens are a different kind and expire after `admin_token_minutes` (default 15), not the 8-hour user session.
 * Wrong password / unknown name / non-admin name all give the same answer, and failures feed the normal lockout counters."""
import pyotp
from flask import Blueprint, current_app
from werkzeug.security import check_password_hash
from . import audit, lockout
from .auth import issue_token, read_token, qr_png_b64, dummy_password_check, otp_check, seal_otp
from .db import get_db, get_setting
from .routes_auth import _public
from .util import ok, err, body

bp = Blueprint("admin_login", __name__)
BAD = "invalid administrator credentials"


def _admin_session(u, how):
    audit.log(get_db(), u, "ADMIN_LOGIN", how)
    return ok({"token": issue_token(u["id"], "admin"), "user": _public(u),
               "expires_in_minutes": min(120, max(5, get_setting(get_db(), "admin_token_minutes")))})


def _fail(db, u, why):
    audit.log(db, u, "ADMIN_LOGIN_FAILED", why, username=(u["username"] if u else "anonymous"))
    return err(BAD, 401)


@bp.post("/admin/login")
def admin_login():
    db, b = get_db(), body()
    uname = b.get("username") if isinstance(b.get("username"), str) else ""
    u = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1", (uname,)).fetchone()
    is_admin = bool(u and u["role"] == "admin")
    wait = lockout.retry_after(db, u) if is_admin else 0
    if wait:
        return err("this location is temporarily locked out after repeated failed attempts - try again later", 429, retry_after=wait)
    good = is_admin and check_password_hash(u["pw_hash"], b.get("password") if isinstance(b.get("password"), str) else "")
    if not good:
        if is_admin:
            lockout.fail(db, u)
        else:
            dummy_password_check(b.get("password"))        # same work as a real check: timing cannot reveal unknown/non-admin names
        return _fail(db, u if is_admin else None, "bad password or not an administrator")
    if u["otp_enabled"]:                              # counters are cleared only after the second factor (see routes_auth.login)
        return ok({"step": "otp", "challenge": issue_token(u["id"], "aotp")})
    return ok({"step": "enroll", "challenge": issue_token(u["id"], "aenroll"),
               "message": "Administrators must use an authenticator app. Set one up now."})


def _user_from(challenge, kind):
    db = get_db()
    uid = read_token(challenge if isinstance(challenge, str) else "", kind)
    return db.execute("SELECT * FROM users WHERE id=? AND role='admin' AND active=1", (uid,)).fetchone() if uid else None


def _count_failure(db, u):
    lockout.fail(db, u)


@bp.post("/admin/otp/verify")
def admin_otp_verify():
    db, b = get_db(), body()
    u = _user_from(b.get("challenge"), "aotp")
    if not u or lockout.retry_after(db, u):
        return err("challenge expired - sign in again", 401)
    if not otp_check(db, current_app.config["KEYRING"], u, b.get("code", "")):
        _count_failure(db, u)
        return _fail(db, u, "bad authenticator code")
    lockout.succeed(db, u)
    return _admin_session(u, "password + authenticator code")


@bp.post("/admin/otp/setup")
def admin_otp_setup():
    db = get_db()
    u = _user_from(body().get("challenge"), "aenroll")
    if not u or u["otp_enabled"]:
        return err("enrolment not available - sign in again", 401)
    secret = pyotp.random_base32()
    db.execute("UPDATE users SET otp_secret=?, otp_enabled=0 WHERE id=?", (seal_otp(current_app.config["KEYRING"], secret), u["id"]))
    uri = pyotp.TOTP(secret).provisioning_uri(u["username"], issuer_name="JusticeLedger-Admin")
    return ok({"secret": secret, "uri": uri, "qr_png_b64": qr_png_b64(uri)})


@bp.post("/admin/otp/enable")
def admin_otp_enable():
    db, b = get_db(), body()
    u = _user_from(b.get("challenge"), "aenroll")
    if not u or u["otp_enabled"] or not u["otp_secret"]:
        return err("enrolment not available - sign in again", 401)
    if not otp_check(db, current_app.config["KEYRING"], u, b.get("code", "")):
        _count_failure(db, u)
        return _fail(db, u, "bad enrolment code")
    lockout.succeed(db, u)
    db.execute("UPDATE users SET otp_enabled=1 WHERE id=?", (u["id"],))
    audit.log(db, u, "OTP_ENABLED", "admin portal enrolment")
    return _admin_session(u, "password + newly enrolled authenticator")
