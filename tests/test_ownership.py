"""Upload ownership verification + profile editing."""
import io
import pyotp
import pytest
from app import create_app
from conftest import make_pdf

PW = "Passw0rdX"


@pytest.fixture()
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("JL_OWNERSHIP_REQUIRED", "1")
    app = create_app(tmp_path); c = app.test_client()
    c.post("/api/auth/register", json={"username": "boss", "full_name": "Admin", "password": PW})
    t = c.post("/api/auth/register", json={"username": "ravi", "full_name": "Ravi K", "password": PW}).json["token"]
    return app, c, {"Authorization": "Bearer " + t}


def up(c, h, text="Sale deed: the vendor sells plot 42. The purchaser shall pay 50 lakh rupees. Title is clear.", **extra):
    data = {"file": (io.BytesIO(make_pdf(text)), "deed.pdf"), "title": "Deed", **extra}
    return c.post("/api/documents", data=data, headers=h, content_type="multipart/form-data")


def test_upload_without_ownership_step_is_refused_and_leaves_nothing(world):
    app, c, h = world
    r = up(c, h); assert r.status_code == 400 and r.json["ownership_required"]
    r = up(c, h, declare="1", password="wrong-pass1"); assert r.status_code == 401
    assert c.get("/api/documents", headers=h).json == []                         # no shell record left behind


def test_valid_attestation_is_signed_on_chain_and_verifies(world):
    app, c, h = world
    r = up(c, h, declare="1", password=PW, issued_by="Sub-Registrar, Chennai", reference="REG/2024/118")
    assert r.status_code == 201 and r.json["ownership_attested"]
    v = c.get("/api/verify/DOC-001", headers=h).json
    assert v["authentic"] and v["check"]["ownership"]["valid"] is True and v["check"]["ownership"]["at"]


def test_tampered_attestation_fails_verification(world):
    app, c, h = world
    up(c, h, declare="1", password=PW, issued_by="Registrar")
    from app import ownership
    att = {"pub": "00" * 32, "sig": "AA==", "at": "x", "issued_by": "Registrar", "reference": ""}
    assert ownership.verify(att, "abc", "ravi") is False


def test_repeated_wrong_password_locks_the_account(world):
    app, c, h = world
    for _ in range(5): up(c, h, declare="1", password="nope-nope1")
    assert up(c, h, declare="1", password=PW).status_code == 429


def test_otp_required_when_enabled(world):
    app, c, h = world
    from app.db import connect
    with app.app_context():
        connect(app.config["JL"].DB_PATH).execute("UPDATE users SET otp_secret=?, otp_enabled=1 WHERE username='ravi'", ("JBSWY3DPEHPK3PXP",))
    assert up(c, h, declare="1", password=PW).status_code == 401
    assert up(c, h, declare="1", password=PW, otp=pyotp.TOTP("JBSWY3DPEHPK3PXP").now()).status_code == 201


def test_profile_edit(world):
    app, c, h = world
    r = c.put("/api/auth/profile", json={"full_name": "Ravi Kumar", "email": "ravi@example.com", "phone": "+91 98765 43210"}, headers=h)
    assert r.status_code == 200 and r.json["user"]["full_name"] == "Ravi Kumar" and r.json["user"]["email"] == "ravi@example.com"
    assert c.put("/api/auth/profile", json={"full_name": "R", "email": "bad"}, headers=h).status_code == 400
    assert c.put("/api/auth/profile", json={"full_name": "Ravi Kumar", "email": "bad"}, headers=h).status_code == 400
    assert c.put("/api/auth/profile", json={"full_name": "Ravi Kumar", "new_password": "Newpass99", "current_password": "x"}, headers=h).status_code == 401
    r = c.put("/api/auth/profile", json={"full_name": "Ravi Kumar", "new_password": "Newpass99", "current_password": PW}, headers=h)
    assert r.status_code == 200
    assert c.get("/api/auth/me", headers=h).status_code == 401                         # the OLD token died with the password change
    h2 = {"Authorization": "Bearer " + r.json["token"]}                                # ...the response carries a fresh one
    assert c.get("/api/auth/me", headers=h2).json["user"]["username"] == "ravi"        # username is not editable
    assert c.post("/api/auth/login", json={"username": "ravi", "password": "Newpass99"}).status_code == 200


def test_branding_reports_logo_only_when_file_exists(world, tmp_path):
    import os
    app, c, h = world
    path = os.path.join(app.static_folder, "img", "tn-logo.png")
    assert os.path.isfile(path) == c.get("/api/branding").json["logo"]
