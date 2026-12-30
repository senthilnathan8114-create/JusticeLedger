"""Separate administrator sign-in: portal-only, mandatory authenticator code, short admin sessions."""
from conftest import otp_code
import time
import pyotp
import pytest
from app import create_app
from app.auth import issue_token

PW = "Passw0rdX"


@pytest.fixture()
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("JL_ADMIN_SEPARATE", "1")
    app = create_app(tmp_path)
    c = app.test_client()
    r = c.post("/api/auth/register", json={"username": "boss", "full_name": "The Admin", "password": PW}).json     # first account = admin (bootstrap)
    c.post("/api/auth/register", json={"username": "worker", "full_name": "A Member", "password": PW})
    return app, c, r["token"]


def H(t): return {"Authorization": "Bearer " + t}


def enroll(c, user="boss"):
    ch = c.post("/api/admin/login", json={"username": user, "password": PW}).json
    assert ch["step"] == "enroll" and "token" not in ch
    sec = c.post("/api/admin/otp/setup", json={"challenge": ch["challenge"]}).json
    return ch["challenge"], sec["secret"]


def portal_login(c, secret, user="boss"):
    ch = c.post("/api/admin/login", json={"username": user, "password": PW}).json
    assert ch["step"] == "otp" and "token" not in ch                       # a password alone never yields a session
    r = c.post("/api/admin/otp/verify", json={"challenge": ch["challenge"], "code": otp_code(secret)})
    assert r.status_code == 200, r.json
    return r.json["token"]


def test_bootstrap_admin_works_but_normal_login_refuses_admins(world):
    app, c, boot = world
    assert c.get("/api/users", headers=H(boot)).status_code == 200          # first-run registration token is an admin token
    r = c.post("/api/auth/login", json={"username": "boss", "password": PW})
    assert r.status_code == 403 and "Administrator portal" in r.json["error"] and "token" not in r.json
    assert c.post("/api/auth/login", json={"username": "worker", "password": PW}).status_code == 200      # members are unaffected


def test_an_ordinary_session_token_for_an_admin_is_useless(world):
    app, c, _ = world
    with app.app_context():
        from app.db import connect
        uid = connect(app.config["JL"].DB_PATH).execute("SELECT id FROM users WHERE username='boss'").fetchone()["id"]
        forged = issue_token(uid, "session")                                # e.g. from a passkey / QR / old login path
    r = c.get("/api/users", headers=H(forged))
    assert r.status_code == 403 and "Administrator portal" in r.json["error"]


def test_portal_rejects_wrong_password_non_admins_and_unknown_users_identically(world):
    app, c, _ = world
    out = [c.post("/api/admin/login", json={"username": u, "password": p}) for u, p in
           (("boss", "wrongpass1"), ("worker", PW), ("nobody", PW))]          # note: worker's password is CORRECT
    assert {r.status_code for r in out} == {401} and len({r.get_data() for r in out}) == 1
    assert all("token" not in r.json and "challenge" not in r.json for r in out)


def test_first_admin_login_forces_authenticator_enrolment_with_a_confirmed_code(world):
    app, c, _ = world
    chal, secret = enroll(c)
    assert c.post("/api/admin/otp/enable", json={"challenge": chal, "code": "000000"}).status_code == 401      # wrong code: nothing enabled
    ch2 = c.post("/api/admin/login", json={"username": "boss", "password": PW}).json
    assert ch2["step"] == "enroll"                                          # still not enrolled
    r = c.post("/api/admin/otp/enable", json={"challenge": ch2["challenge"], "code": otp_code(secret)})
    assert r.status_code == 200 and r.json["expires_in_minutes"] == 15
    me = c.get("/api/auth/me", headers=H(r.json["token"])).json["user"]
    assert me["role"] == "admin"
    assert c.get("/api/users", headers=H(r.json["token"])).status_code == 200


def test_later_logins_need_password_plus_code_and_bad_codes_fail(world):
    app, c, _ = world
    chal, secret = enroll(c)
    assert c.post("/api/admin/otp/enable", json={"challenge": chal, "code": otp_code(secret)}).status_code == 200
    ch = c.post("/api/admin/login", json={"username": "boss", "password": PW}).json
    assert ch["step"] == "otp"
    assert c.post("/api/admin/otp/verify", json={"challenge": ch["challenge"], "code": "123456"}).status_code == 401
    assert c.post("/api/admin/otp/verify", json={"challenge": "garbage", "code": otp_code(secret)}).status_code == 401
    tok = portal_login(c, secret)
    assert c.get("/api/users", headers=H(tok)).status_code == 200


def test_challenge_kinds_are_not_interchangeable(world):
    app, c, boot = world
    chal, secret = enroll(c)
    # an enrolment challenge cannot be used as a login challenge, and a session/admin token is not a challenge
    assert c.post("/api/admin/otp/verify", json={"challenge": chal, "code": otp_code(secret)}).status_code == 401
    assert c.post("/api/admin/otp/verify", json={"challenge": boot, "code": otp_code(secret)}).status_code == 401
    assert c.post("/api/admin/otp/setup", json={"challenge": boot}).status_code == 401


def test_repeated_failures_lock_the_admin_account_even_for_the_right_password(world):
    app, c, _ = world
    for _ in range(5):
        c.post("/api/admin/login", json={"username": "boss", "password": "wrongpass1"})
    r = c.post("/api/admin/login", json={"username": "boss", "password": PW})
    assert r.status_code == 429 and "locked" in r.json["error"]


def test_admin_sessions_expire_after_the_short_admin_window(world, monkeypatch):
    app, c, _ = world
    chal, secret = enroll(c)
    tok = c.post("/api/admin/otp/enable", json={"challenge": chal, "code": otp_code(secret)}).json["token"]
    assert c.get("/api/users", headers=H(tok)).status_code == 200
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 16 * 60)             # 16 minutes later (window is 15)
    assert c.get("/api/users", headers=H(tok)).status_code == 401
    # an ordinary member session is still valid at that point (8-hour window)
    mem = c.post("/api/auth/login", json={"username": "worker", "password": PW}).json["token"]
    assert c.get("/api/auth/me", headers=H(mem)).status_code == 200


def test_the_separation_switch_cannot_be_turned_off_from_inside_the_app(world):
    app, c, boot = world
    assert c.put("/api/settings", headers=H(boot), json={"admin_separate_login": 0}).status_code == 400
    assert c.put("/api/settings", headers=H(boot), json={"admin_token_minutes": 30}).status_code == 200


def test_admin_events_are_in_the_activity_log(world):
    app, c, boot = world
    c.post("/api/auth/login", json={"username": "boss", "password": PW})                 # refused
    c.post("/api/admin/login", json={"username": "boss", "password": "wrongpass1"})      # failed
    chal, secret = enroll(c)
    tok = c.post("/api/admin/otp/enable", json={"challenge": chal, "code": otp_code(secret)}).json["token"]
    acts = {a["action"] for a in c.get("/api/activity", headers=H(tok)).json}
    assert {"LOGIN_REFUSED", "ADMIN_LOGIN_FAILED", "ADMIN_LOGIN", "OTP_ENABLED"} <= acts


def test_every_non_portal_signin_route_refuses_admins(world):
    app, c, boot = world
    # QR login
    qr = c.post("/api/users/1/qr", headers=H(boot)).json
    r = c.post("/api/auth/qr-login", json={"username": "boss", "code": qr.get("code") or qr.get("qr_code") or ""})
    assert r.status_code in (400, 401, 403) and "token" not in r.json
    # OTP-after-password path for an admin who enabled OTP on the normal side
    with app.app_context():
        from app.db import connect
        db = connect(app.config["JL"].DB_PATH)
        db.execute("UPDATE users SET otp_secret=?, otp_enabled=1 WHERE username='boss'", ("JBSWY3DPEHPK3PXP",))
    assert c.post("/api/auth/login", json={"username": "boss", "password": PW}).status_code == 403
    ch = issue_otp_challenge(app)
    r = c.post("/api/auth/otp/verify", json={"challenge": ch, "code": otp_code("JBSWY3DPEHPK3PXP")})
    assert r.status_code == 403 and "Administrator portal" in r.json["error"] and "token" not in r.json


def issue_otp_challenge(app):
    from app.db import connect
    with app.app_context():
        uid = connect(app.config["JL"].DB_PATH).execute("SELECT id FROM users WHERE username='boss'").fetchone()["id"]
        return issue_token(uid, "otp")
