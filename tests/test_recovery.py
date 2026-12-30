"""Security review #7: lost password / lost authenticator must be recoverable without editing the database by hand."""
import pyotp
from app.db import connect
from manage import reset_user, main


def test_admin_reset_issues_one_time_password_and_forces_change(api):
    r = api.post("admin1", "/api/users/2/reset")
    assert r.status_code == 200 and r.json["username"] == "advocate"
    temp = r.json["temporary_password"]
    assert api.login("advocate", "Passw0rdX").status_code == 401                       # old password dead
    assert api.get("advocate", "/api/auth/me").status_code == 401                      # old sessions signed out
    assert api.login("advocate", temp).status_code == 200
    gate = api.get("advocate", "/api/documents")
    assert gate.status_code == 403 and gate.json["must_change"] is True               # nothing works until the password is changed
    assert api.get("advocate", "/api/auth/me").status_code == 200
    bad = api.put("advocate", "/api/auth/profile", json={"full_name": "A B", "new_password": "Newpass99x", "current_password": "wrong"})
    assert bad.status_code == 401
    ok = api.put("advocate", "/api/auth/profile", json={"full_name": "Advocate Two", "new_password": "Newpass99x", "current_password": temp})
    assert ok.status_code == 200
    api.tok["advocate"] = ok.json["token"]
    assert api.get("advocate", "/api/documents").status_code == 200


def test_reset_is_admin_only_and_not_for_yourself(api):
    assert api.post("advocate", "/api/users/1/reset").status_code == 403
    assert api.post("admin1", "/api/users/1/reset").status_code == 400
    assert api.post("admin1", "/api/users/999/reset").status_code == 404


def test_reset_clears_authenticator_and_lockout(api, app):
    db = connect(app.config["JL"].DB_PATH)
    db.execute("UPDATE users SET otp_enabled=1, otp_secret=?, failed_logins=4, locked_until=9999999999 WHERE id=2", ("x",))
    db.execute("INSERT INTO login_guard(user_id,ip,fails,locked_until,last_ok,updated) VALUES(2,'1.2.3.4',5,9999999999,0,0)")
    assert api.post("admin1", "/api/users/2/reset").status_code == 200
    u = db.execute("SELECT otp_enabled, otp_secret, failed_logins, locked_until, must_change FROM users WHERE id=2").fetchone()
    assert (u["otp_enabled"], u["otp_secret"], u["failed_logins"], u["locked_until"], u["must_change"]) == (0, None, 0, 0, 1)
    assert db.execute("SELECT COUNT(*) FROM login_guard WHERE user_id=2").fetchone()[0] == 0
    assert db.execute("SELECT 1 FROM activity WHERE action='USER_RESET'").fetchone()


def test_console_reset_recovers_a_locked_out_sole_admin(api, app, capsys):
    path = app.config["JL"].DB_PATH
    connect(path).execute("UPDATE users SET otp_enabled=1, otp_secret='lost' WHERE username='admin1'")
    assert main(["reset-user", "admin1", "--data", str(path.parent)]) == 0
    temp = capsys.readouterr().out.split(": ")[1].split("\n")[0]
    assert api.login("admin1", temp).status_code == 200
    assert main(["reset-user", "nobody", "--data", str(path.parent)]) == 1
