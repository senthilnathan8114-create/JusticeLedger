"""Phase 4 - authentication, multi-factor login and role-based access control."""
import base64, hashlib, hmac, io, re, time
from functools import wraps
from flask import request, g, current_app, jsonify
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash
from .config import PERMISSIONS
from .db import get_db, get_setting

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
SESSION_KINDS = ("session", "admin")

# A real hash made with the same algorithm and cost as genuine ones: checking a password against it for unknown usernames
# keeps response time identical, so response timing cannot be used to discover which usernames exist.
_DUMMY_HASH = generate_password_hash("jl-timing-equaliser-not-a-password")


def dummy_password_check(pw):
    check_password_hash(_DUMMY_HASH, pw if isinstance(pw, str) else "")


def _ser():
    return URLSafeTimedSerializer(current_app.config["JL"].SECRET_KEY, salt="jl-auth")


def issue_token(user_id, kind="session"):
    """Signed, expiring token. Session/admin tokens also carry the account's session version `v`; bumping it (logout, password
    change, role change, deactivation) instantly invalidates every token issued before - tokens are revocable."""
    payload = {"uid": user_id, "k": kind}
    if kind in SESSION_KINDS:
        row = get_db().execute("SELECT tver FROM users WHERE id=?", (user_id,)).fetchone()
        payload["v"] = row["tver"] if row else 0
    return _ser().dumps(payload)


def _load(token, kind, max_age=None):
    try:
        if max_age is None:
            max_age = (get_setting(get_db(), "token_ttl_minutes") * 60 if kind == "session" else
                       min(120, max(5, get_setting(get_db(), "admin_token_minutes"))) * 60 if kind == "admin" else 300)
        data = _ser().loads(token, max_age=max_age)
        return data if isinstance(data, dict) and data.get("k") == kind else None
    except (BadSignature, SignatureExpired):
        return None


def read_token(token, kind="session", max_age=None):
    data = _load(token, kind, max_age)
    return data["uid"] if data else None


def revoke_sessions(db, user_id):
    """Invalidate every session/admin token of this account."""
    db.execute("UPDATE users SET tver=tver+1 WHERE id=?", (user_id,))


# ---------------------------------------------------------------- passwords
COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "passw0rd", "passw0rd1", "p@ssw0rd", "p@ssword1", "12345678", "123456789",
    "1234567890", "12345678a", "qwerty123", "qwertyui", "qwertyuiop", "1q2w3e4r", "iloveyou", "iloveyou1", "welcome1", "welcome123",
    "letmein1", "letmein123", "admin123", "admin1234", "administrator1", "abc12345", "abcd1234", "abcdefg1", "changeme1", "changeme123",
    "monkey123", "dragon123", "football1", "baseball1", "sunshine1", "princess1", "trustno1", "justice123", "justiceledger1", "india123",
}


def password_problem(pw, username=""):
    """Returns a message if the password is unacceptable, else None. Length is capped because hashing cost grows with input."""
    if not isinstance(pw, str) or len(pw) < 8:
        return "password must be at least 8 characters, with letters and numbers"
    if len(pw) > 128:
        return "password must be at most 128 characters"
    if not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        return "password must be at least 8 characters, with letters and numbers"
    low = pw.lower()
    if low in COMMON_PASSWORDS or len(set(low)) < 4:
        return "that password is too common or too repetitive - choose another"
    if username and username.lower() in low and len(username) >= 3:
        return "password must not contain your username"
    return None


def password_ok(pw, username=""):
    return password_problem(pw, username) is None


# ---------------------------------------------------------------- two-factor (TOTP)
def otp_secret(ring, row):
    """The user's TOTP secret in clear (it is stored sealed under the master key; legacy plaintext text cells are still read)."""
    v = row["otp_secret"]
    if v is None:
        return None
    return ring.unseal(bytes(v)).decode() if isinstance(v, (bytes, bytearray, memoryview)) else str(v)


def seal_otp(ring, secret):
    return ring.seal(secret.encode())


def otp_check(db, ring, row, code, consume=True, secret=None):
    """Verify a 6-digit code (+-1 step). With consume=True a code is accepted ONCE: its time-step is stored and the same or an
    older step is refused afterwards, so a code observed over a shoulder or in a log cannot be replayed."""
    import pyotp
    secret = secret or otp_secret(ring, row)
    code = str(code or "").strip()
    if not secret or len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    totp, now, last = pyotp.TOTP(secret), int(time.time()), row["otp_last_step"] or 0
    for off in (-1, 0, 1):
        step = now // 30 + off
        if (not consume or step > last) and hmac.compare_digest(totp.at(step * 30), code):
            if consume:
                db.execute("UPDATE users SET otp_last_step=? WHERE id=?", (step, row["id"]))
            return True
    return False



# ---- evidence keys: low-entropy secrets typed by people, so they get a memory-hard KDF (scrypt), not a bare SHA-256.
# Legacy rows hold sha256(salt+key) as 64 hex chars; they still verify and are upgraded on the next successful access.
def hash_evidence_key(salt, key):
    d = hashlib.scrypt(key.encode(), salt=bytes.fromhex(salt) if re.fullmatch(r"[0-9a-f]+", salt or "") else salt.encode(),
                       n=2 ** 14, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return "scrypt$" + d.hex()


def needs_rehash(stored):
    return not (stored or "").startswith("scrypt$")


def check_evidence_key(salt, key, stored):
    if (stored or "").startswith("scrypt$"):
        return hmac.compare_digest(hash_evidence_key(salt, key), stored)
    return hmac.compare_digest(hashlib.sha256((salt + key).encode()).hexdigest(), stored or "")


def can(user, perm):
    perms = PERMISSIONS.get(user["role"], set())
    return "*" in perms or perm in perms


def current_user():
    h = request.headers.get("Authorization", "")
    tok = h[7:] if h.startswith("Bearer ") else ""      # header only: a token in a URL would leak into logs, history and Referer headers
    key = request.headers.get("X-API-Key", "")
    if key and not tok:                                  # external system (e-filing) - key is stored only as a SHA-256 hash
        from .blockchain import sha256_hex
        return get_db().execute("SELECT u.* FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=? AND k.active=1 AND u.active=1",
                                (sha256_hex(key.encode()),)).fetchone()
    if not tok:
        return None
    g.token_kind = "admin"
    data = _load(tok, "admin")
    if not data:
        g.token_kind = "session"
        data = _load(tok, "session")
    if not data:
        return None
    u = get_db().execute("SELECT * FROM users WHERE id=? AND active=1", (data["uid"],)).fetchone()
    if not u or data.get("v", 0) != u["tver"]:                       # revoked: logout / password change / role change / deactivation
        return None
    if g.token_kind == "admin" and u["role"] != "admin":              # an admin token is only valid while the account is still an administrator
        return None
    return u


MUST_CHANGE_ALLOWED = {"/api/auth/profile", "/api/auth/me", "/api/auth/logout"}


def login_required(perm=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if not u:
                return jsonify(error="authentication required"), 401
            if perm and not can(u, perm):
                return jsonify(error=f"role '{u['role']}' lacks permission '{perm}'"), 403
            if u["role"] == "admin" and current_app.config["JL"].ADMIN_SEPARATE and not request.headers.get("X-API-Key") and getattr(g, "token_kind", "") != "admin":
                return jsonify(error="administrator sessions must come from the Administrator portal (#/admin)"), 403
            if u["must_change"] and request.path not in MUST_CHANGE_ALLOWED:      # temporary password issued by an administrator
                return jsonify(error="you must set a new password before continuing", must_change=True), 403
            g.user = u
            return fn(*a, **kw)
        return wrapper
    return deco


def qr_png_b64(text):
    import qrcode
    img = qrcode.make(text, box_size=6, border=2)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


def qr_png_bytes(text):
    return base64.b64decode(qr_png_b64(text))
