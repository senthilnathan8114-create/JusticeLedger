import io, os, time as _time, pyotp, pytest
os.environ.setdefault("JL_OWNERSHIP_REQUIRED", "0")   # legacy tests upload without the ownership step; tests/test_ownership.py turns it ON
os.environ.setdefault("JL_ADMIN_SEPARATE", "0")      # legacy tests sign admins in through the ordinary endpoint; tests/test_admin_portal.py turns the rule ON
from reportlab.pdfgen import canvas
from app import create_app

_real_time = _time.time


class _Clock:
    offset = 0.0


CLOCK = _Clock()


@pytest.fixture(autouse=True)
def _virtual_clock(monkeypatch):
    """Authenticator codes are single-use (replay protection), so a test that signs in several times needs a new 30-second
    window each time. otp_code() advances this virtual clock instead of sleeping; tokens and lockouts follow the same clock."""
    CLOCK.offset = 0.0
    monkeypatch.setattr(_time, "time", lambda: _real_time() + CLOCK.offset)
    yield


def otp_code(secret, advance=31):
    """A fresh, never-used TOTP code (moves the virtual clock forward into the next 30-second window first)."""
    CLOCK.offset += advance
    return pyotp.TOTP(secret).at(_time.time())


@pytest.fixture()
def app(tmp_path):
    return create_app(tmp_path)


@pytest.fixture()
def client(app):
    return app.test_client()


def make_pdf(text="This Agreement is made between the Plaintiff and the Defendant. The Defendant shall pay indemnity of 5000 rupees. "
                  "The court has jurisdiction over this matter. Hearing is adjourned to the next date.", producer=None):
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    if producer:
        c.setProducer(producer)
    y = 800
    for line in text.split(". "):
        c.drawString(60, y, line[:95]); y -= 20
    c.save()
    return buf.getvalue()


class Api:
    """Tiny helper that keeps bearer tokens per user."""
    def __init__(self, client):
        self.c, self.tok = client, {}

    def vget(self, url):
        """Anonymous GET of the public verification URL. Old-style '/api/verify/DOC-001...' is mapped to the document's secret
        public reference, exactly as a person scanning the QR code would use it (sequential numbers are no longer public)."""
        import re as _re
        from app.db import connect
        m = _re.match(r"(/api/verify/)(DOC-\d+)(.*)$", url)
        if m:
            row = connect(self.c.application.config["JL"].DB_PATH).execute("SELECT public_ref FROM documents WHERE doc_no=?", (m.group(2),)).fetchone()
            url = m.group(1) + (row["public_ref"] if row else "no-such") + m.group(3)
        return self.c.get(url)

    def reg(self, username, name="Test User", pw="Passw0rdX"):
        r = self.c.post("/api/auth/register", json={"username": username, "full_name": name, "password": pw})
        assert r.status_code == 200, r.json
        self.tok[username] = r.json["token"]
        return r.json

    def login(self, username, pw="Passw0rdX"):
        r = self.c.post("/api/auth/login", json={"username": username, "password": pw})
        if r.status_code == 200 and "token" in r.json:
            self.tok[username] = r.json["token"]
        return r

    def h(self, u):
        return {"Authorization": "Bearer " + self.tok[u]}

    def get(self, u, url, **kw): return self.c.get(url, headers=self.h(u), **kw)
    def post(self, u, url, **kw): return self.c.post(url, headers=self.h(u), **kw)
    def patch(self, u, url, **kw): return self.c.patch(url, headers=self.h(u), **kw)
    def put(self, u, url, **kw): return self.c.put(url, headers=self.h(u), **kw)
    def delete(self, u, url, **kw): return self.c.delete(url, headers=self.h(u), **kw)

    def upload(self, u, data, name="doc.pdf", title="Sale Deed", url="/api/documents", **form):
        return self.post(u, url, data={"file": (io.BytesIO(data), name), "title": title, **form}, content_type="multipart/form-data")


@pytest.fixture()
def api(client):
    a = Api(client)
    a.reg("admin1", "Admin One")          # first user becomes administrator
    a.reg("advocate", "Advocate Two")     # later users are members
    return a


def add_org(api, username="court1", role="court"):
    r = api.post("admin1", "/api/users", json={"username": username, "full_name": "Court Clerk", "role": role, "password": "Passw0rdX"})
    assert r.status_code == 201, r.json
    api.login(username)


def make_edited_pdf():
    """A genuine incremental update (2 revision sections) re-saved by an image editor - what a real edit leaves behind."""
    from pypdf import PdfWriter
    w = PdfWriter(fileobj=io.BytesIO(make_pdf()), incremental=True)
    w.add_metadata({"/Producer": "Adobe Photoshop"})
    out = io.BytesIO(); w.write(out)
    return out.getvalue()


# ---------------------------------------------------------------- multi-node network harness
class Node:
    def __init__(self, name, path, genesis, transport, url):
        self.name, self.url = name, url
        self.app = create_app(path, genesis=genesis, transport=transport)
        self.api = Api(self.app.test_client())
        self.api.reg("admin_" + name, "Admin " + name)
        self.admin = "admin_" + name

    @property
    def db(self):
        from app.db import connect
        return connect(self.app.config["JL"].DB_PATH)

    def info(self):
        return self.api.c.get("/api/node/info").json


def make_network(tmp_path, names=("A", "B", "C"), validators=None, connect=True):
    """Spin up in-process nodes sharing one genesis. `validators` = names allowed to sign (default: all)."""
    from app.config import Config
    from app import _load_signing_key
    from app.blockchain import node_id_of
    validators = list(validators or names)
    keys = {}
    for n in names:                                   # pre-create each node's identity so the genesis can name it
        d = tmp_path / n; d.mkdir(parents=True, exist_ok=True)
        keys[n] = node_id_of(_load_signing_key(d / "signing.pem"))
    genesis = {"network": "test-net", "validators": [{"node_id": keys[n], "name": n} for n in validators]}
    clients, offline = {}, set()

    def transport(url, method, path, headers, body):
        if url in offline:
            raise ConnectionError("offline")
        c = clients[url]
        r = c.open(path, method=method, headers=headers, json=body)
        return r.status_code, (r.get_json(silent=True) or {})

    nodes = {}
    for n in names:
        nodes[n] = Node(n, tmp_path / n, genesis, transport, f"http://{n.lower()}.test")
        clients[nodes[n].url] = nodes[n].api.c
    if connect:                                       # full mesh
        for n in names:
            for m in names:
                if n != m:
                    r = nodes[n].api.post(nodes[n].admin, "/api/node/peers", json={"url": nodes[m].url, "name": m})
                    assert r.status_code == 201, r.json
    nodes["_offline"], nodes["_genesis"], nodes["_keys"] = offline, genesis, keys
    return nodes
