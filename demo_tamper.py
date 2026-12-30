"""Viva demo: shows every tamper-detection layer working. Runs in a throw-away temp directory - never touches real data.
Usage: python demo_tamper.py"""
import io, tempfile
from reportlab.pdfgen import canvas
import os; os.environ["JL_ADMIN_SEPARATE"] = "0"; os.environ["JL_OWNERSHIP_REQUIRED"] = "0"   # this script signs in as admin through the normal endpoint (the real server uses the admin portal)
from app import create_app
from app.db import connect


def pdf(text):
    b = io.BytesIO(); c = canvas.Canvas(b); c.drawString(60, 800, text); c.save(); return b.getvalue()


def line(ok, msg):
    print(("  [DETECTED] " if ok else "  [MISSED!!] ") + msg)


def main():
    d = tempfile.mkdtemp(); app = create_app(d); c = app.test_client(); cfg = app.config["JL"]
    tok = c.post("/api/auth/register", json={"username": "demo_admin", "full_name": "Demo", "password": "Demo@1234"}).json["token"]
    H = {"Authorization": "Bearer " + tok}
    original = pdf("Sale deed: Plot 42 sold for Rs 50,00,000")
    r = c.post("/api/documents", headers=H, data={"file": (io.BytesIO(original), "deed.pdf"), "title": "Sale Deed"}, content_type="multipart/form-data").json
    print(f"1. Stored DOC-001  sha256={r['sha256'][:24]}...  recorded in block #{r['block_index']}")
    REF = c.get("/api/verify/DOC-001", headers=H).json["public_ref"]     # the QR code carries this secret reference (sequential numbers are not public)
    print("   Public verify:", "AUTHENTIC" if c.get(f"/api/verify/{REF}").json["authentic"] else "FAILED")

    print("\n2. Attack: someone edits a copy of the deed (price changed) and presents it")
    fake = pdf("Sale deed: Plot 42 sold for Rs 5,00,000")
    res = c.post("/api/verify/upload", data={"file": (io.BytesIO(fake), "x.pdf"), "doc_no": REF}, content_type="multipart/form-data").json
    line(not res["authentic"], res["message"])

    print("\n3. Attack: attacker flips a byte of the stored (encrypted) file on the server disk")
    p = cfg.VAULT_DIR / r["cid"]; raw = p.read_bytes(); p.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    v = c.get(f"/api/verify/{REF}").json
    line(not v["authentic"], "verify -> " + v["check"]["reason"]); p.write_bytes(raw)

    print("\n4. Attack: attacker edits the hash in the database")
    db = connect(cfg.DB_PATH); db.execute("UPDATE doc_versions SET sha256=?", ("0" * 64,))
    line(not c.get(f"/api/verify/{REF}").json["authentic"], "verify -> " + c.get(f"/api/verify/{REF}").json["check"]["reason"])
    db.execute("UPDATE doc_versions SET sha256=?", (r["sha256"],))

    print("\n5. Attack: attacker rewrites the transaction inside the blockchain block")
    row = db.execute("SELECT txs FROM blocks WHERE idx=?", (r["block_index"],)).fetchone()
    db.execute("UPDATE blocks SET txs=? WHERE idx=?", (row["txs"].replace(r["sha256"], "f" * 64), r["block_index"]))
    chain = c.get("/api/chain/validate", headers=H).json
    line(not chain["valid"], "chain validate -> " + "; ".join(f"block {e['block']}: {e['error']}" for e in chain["errors"]))
    db.execute("UPDATE blocks SET txs=? WHERE idx=?", (row["txs"], r["block_index"]))
    print("   (restored) chain valid again:", c.get("/api/chain/validate", headers=H).json["valid"])

    print("\n6. Attack: attacker edits the audit log to hide an action")
    db.execute("UPDATE activity SET detail='nothing happened' WHERE id=1")
    a = c.get("/api/activity/verify", headers=H).json
    line(not a["valid"], f"activity log verify -> row {a['errors'][0]['id']}: {a['errors'][0]['error']}")
    print("\nAll layers: SHA-256 file hash | AES-GCM + content address | ledger vs DB | Merkle/hash-link chain | hash-chained audit log")


if __name__ == "__main__":
    main()
