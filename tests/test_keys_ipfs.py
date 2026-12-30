import hashlib, io, json, re, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest
from app import create_app
from app.keys import KeyRing, split_secret, recover_secret
from app.storage import Vault, IPFSBackend, IntegrityError
from conftest import Api, make_pdf


@pytest.fixture()
def api(tmp_path):
    a = Api(create_app(tmp_path).test_client()); a.reg("admin1", "Admin"); a.reg("advocate", "Adv"); return a


def test_key_rotation_keeps_files_and_content_addresses(api, tmp_path):
    pdf = make_pdf(); r = api.upload("advocate", pdf); cid = r.json["cid"]
    ring_dir = tmp_path / "keys"
    assert (ring_dir / "k1.key").exists()
    assert api.post("admin1", "/api/keys/rotate", json={"password": "wrong-pass1"}).status_code == 403     # re-auth required
    assert api.post("advocate", "/api/keys/rotate", json={"password": "Passw0rdX"}).status_code == 403     # admin only
    rot = api.post("admin1", "/api/keys/rotate", json={"password": "Passw0rdX"})
    assert rot.status_code == 200 and rot.json["new_version"] == 2 and rot.json["rewrapped_files"] == 1
    assert not (ring_dir / "k1.key").exists() and (ring_dir / "k2.key").exists()                  # old key destroyed
    d = api.get("advocate", "/api/documents/1").json
    assert d["cid"] == cid                                                                         # on-chain content address unchanged
    assert api.get("advocate", "/api/documents/1/download").data == pdf                            # still decrypts
    assert api.vget("/api/verify/DOC-001").json["authentic"]
    st = api.get("admin1", "/api/keys/status").json
    assert st["current_version"] == 2 and st["vault_files_use_versions"] == [2] and st["search_index_uses_versions"] == [2]
    assert st["history"][0]["to"] == 2                                                              # rotation recorded on the ledger
    assert "KEY_ROTATED" in [a["action"] for a in api.get("admin1", "/api/activity").json]


def test_shamir_shares_recover_lost_key(api, tmp_path):
    pdf = make_pdf(); api.upload("advocate", pdf)
    sh = api.post("admin1", "/api/keys/shares", json={"password": "Passw0rdX", "shares": 5, "threshold": 3}).json
    assert len(sh["shares"]) == 5 and "ONCE" in sh["warning"]
    assert api.post("admin1", "/api/keys/shares", json={"password": "Passw0rdX", "shares": 2, "threshold": 5}).status_code == 400
    # disaster: key directory destroyed. Any 3 custodians rebuild it into a fresh ring and the old vault decrypts again.
    kid, key = recover_secret([sh["shares"][4], sh["shares"][1], sh["shares"][2]])
    assert KeyRing.commitment_of(key) == sh["commitment"]                                           # matches the on-chain commitment
    fresh = KeyRing(tmp_path / "recovered", create=False); fresh.install(kid, key)
    cid = api.get("advocate", "/api/documents/1").json["cid"]
    assert Vault(tmp_path / "vault", fresh).get(cid) == pdf
    with pytest.raises(ValueError):
        recover_secret(sh["shares"][:2])                                                            # below threshold
    other = split_secret(b"\x01" * 32, 5, 3, 1)
    with pytest.raises(ValueError):                                                                 # mixing shares of different secrets is rejected
        recover_secret([sh["shares"][0], sh["shares"][1], other[2]])


def test_keytool_cli_roundtrip(tmp_path):
    import subprocess, sys, os
    root = os.path.dirname(os.path.dirname(__file__))
    KeyRing(tmp_path / "keys")
    run = lambda *a: subprocess.run([sys.executable, "keytool.py", *a], cwd=root, capture_output=True, text=True)
    out = run("split", "--data", str(tmp_path), "--shares", "4", "--threshold", "2").stdout
    shares = re.findall(r"JLSHARE-\S+", out); commit = re.search(r"commitment (\w+)", out).group(1)
    assert len(shares) == 4
    r = run("recover", "--data", str(tmp_path / "new"), "--share", shares[3], "--share", shares[0], "--commitment", commit)
    assert "Recovered master key version 1" in r.stdout, r.stderr
    assert (tmp_path / "new" / "keys" / "k1.key").read_bytes() == (tmp_path / "keys" / "k1.key").read_bytes()
    bad = run("recover", "--data", str(tmp_path / "bad"), "--share", shares[3], "--share", shares[0], "--commitment", "0" * 64)
    assert bad.returncode != 0 and not (tmp_path / "bad" / "keys" / "k1.key").exists()


# ---------------------------------------------------------------- IPFS adapter vs a fake Kubo HTTP API
class FakeIPFS(BaseHTTPRequestHandler):
    store = {}
    def log_message(self, *a): pass
    def do_POST(self):
        if self.path.startswith("/api/v0/add"):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            m = re.search(rb"\r\n\r\n(.*)\r\n--[0-9a-f]+--\r\n$", body, re.S)
            data = m.group(1)
            cid = "bafyfake" + hashlib.sha256(data).hexdigest()[:40]
            FakeIPFS.store[cid] = data
            out = json.dumps({"Name": "blob", "Hash": cid, "Size": str(len(data))}).encode()
        elif self.path.startswith("/api/v0/cat?arg="):
            out = FakeIPFS.store.get(self.path.split("arg=")[1], b"")
            if not out:
                self.send_response(500); self.end_headers(); return
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


@pytest.fixture()
def ipfs():
    FakeIPFS.store = {}
    srv = HTTPServer(("127.0.0.1", 0), FakeIPFS); threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_vault_on_ipfs_stores_only_ciphertext_and_detects_tampering(tmp_path, ipfs, monkeypatch):
    monkeypatch.setenv("JL_IPFS_API", ipfs)
    api = Api(create_app(tmp_path).test_client()); api.reg("admin1", "A"); api.reg("adv", "B")
    secret_text = "CONFIDENTIAL settlement of Rs 99,99,999 between plaintiff and defendant."
    pdf = make_pdf(secret_text)
    r = api.upload("adv", pdf)
    assert r.status_code == 201 and r.json["cid"].startswith("bafyfake")                           # CID comes from the IPFS node
    assert FakeIPFS.store and all(b"CONFIDENTIAL" not in blob and b"%PDF" not in blob for blob in FakeIPFS.store.values())
    assert all(p.suffix == ".meta" for p in (tmp_path / "vault").iterdir())                         # locally: sealed-key metadata only, no blobs
    assert api.get("adv", "/api/documents/1/download").data == pdf
    assert api.vget("/api/verify/DOC-001").json["authentic"]
    assert api.get("admin1", "/api/keys/status").json["storage_backend"] == "ipfs"
    cid = r.json["cid"]; blob = FakeIPFS.store[cid]; FakeIPFS.store[cid] = blob[:-1] + bytes([blob[-1] ^ 1])   # node serves altered bytes
    assert api.vget("/api/verify/DOC-001").json["authentic"] is False
    assert api.get("adv", "/api/documents/1/download").status_code == 409


def test_ipfs_unreachable_is_an_integrity_error(tmp_path):
    v = Vault(tmp_path / "v", KeyRing(tmp_path / "k"), IPFSBackend("http://127.0.0.1:9", timeout=1))
    with pytest.raises(Exception):
        v.put(b"x")
