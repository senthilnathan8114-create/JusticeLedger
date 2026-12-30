"""Server-side guard-rails for passkeys. The positive path (a real authenticator creating and using a credential) is
exercised in a real browser by tests/e2e_browser.py with Chrome's virtual authenticator."""
from conftest import add_org


def test_registration_requires_login_and_returns_uv_required_options(api):
    assert api.c.post("/api/auth/webauthn/register/options").status_code == 401
    assert api.post("advocate", "/api/auth/webauthn/register/options").status_code == 403       # needs the password again
    r = api.post("advocate", "/api/auth/webauthn/register/options", json={"password": "Passw0rdX"}).json
    o = r["options"]
    assert o["rp"]["id"] == "localhost" and o["user"]["name"] == "advocate"
    assert o["authenticatorSelection"]["userVerification"] == "required"        # biometric / PIN is mandatory
    assert len(o["challenge"]) >= 40 and r["challenge_id"]


def test_challenge_is_single_use_and_bound_to_the_user(api):
    r = api.post("advocate", "/api/auth/webauthn/register/options", json={"password": "Passw0rdX"}).json
    bad = {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": {"clientDataJSON": "AAAA", "attestationObject": "AAAA"}}
    assert api.post("advocate", "/api/auth/webauthn/register/verify", json={"challenge_id": r["challenge_id"], "credential": bad}).status_code == 400
    # the failed attempt consumed the challenge: a retry with the same id is refused outright
    again = api.post("advocate", "/api/auth/webauthn/register/verify", json={"challenge_id": r["challenge_id"], "credential": bad})
    assert again.status_code == 400 and "expired or already used" in again.json["error"]
    # another user cannot redeem someone else's challenge
    r2 = api.post("advocate", "/api/auth/webauthn/register/options", json={"password": "Passw0rdX"}).json
    assert api.post("admin1", "/api/auth/webauthn/register/verify", json={"challenge_id": r2["challenge_id"], "credential": bad}).status_code == 400


def test_login_without_a_registered_passkey_is_refused_uniformly(api):
    a = api.c.post("/api/auth/webauthn/login/options", json={"username": "advocate"})
    b = api.c.post("/api/auth/webauthn/login/options", json={"username": "no_such_user"})
    assert a.status_code == b.status_code == 404 and a.json == b.json         # no username enumeration


def test_login_verify_rejects_garbage_and_unknown_credentials(api):
    r = api.c.post("/api/auth/webauthn/login/verify", json={"challenge_id": "nope", "credential": {"id": "x"}})
    assert r.status_code == 401
    assert api.c.post("/api/auth/webauthn/login/verify", json={}).status_code == 401
    acts = [a["action"] for a in api.get("admin1", "/api/activity").json]
    assert "LOGIN_FAILED" in acts


def test_credentials_list_and_remove_are_per_user(api):
    assert api.get("advocate", "/api/auth/webauthn/credentials").json == []
    assert api.delete("advocate", "/api/auth/webauthn/credentials/1").status_code == 404
