"""Load demo data through the real API (so every record is hashed, signed and on the ledger).
Usage:  python seed.py          (refuses to run if users already exist)
DEMO credentials only - change or delete these accounts before any real use."""
import io, secrets, sys
from datetime import date, timedelta
from reportlab.pdfgen import canvas
import os; os.environ["JL_ADMIN_SEPARATE"] = "0"; os.environ["JL_OWNERSHIP_REQUIRED"] = "0"   # this script signs in as admin through the normal endpoint (the real server uses the admin portal)
from app import create_app

# A fresh random password on every run (a fixed, published demo password is a standing backdoor). Override with JL_SEED_PASSWORD.
PW = os.environ.get("JL_SEED_PASSWORD") or ("Jl-" + secrets.token_urlsafe(9) + "-9a")


def pdf(title, lines):
    b = io.BytesIO(); c = canvas.Canvas(b); c.setTitle(title); c.setFont("Helvetica-Bold", 14); c.drawString(60, 800, title); c.setFont("Helvetica", 10)
    y = 770
    for ln in lines:
        c.drawString(60, y, ln); y -= 16
    c.save(); return b.getvalue()


def main():
    app = create_app(); c = app.test_client()
    if c.post("/api/auth/login", json={"username": "nandy", "password": PW}).status_code != 401:
        sys.exit("Seed data already present - delete the data/ folder to start fresh.")
    tok = {}

    def reg(u, n):
        r = c.post("/api/auth/register", json={"username": u, "full_name": n, "password": PW}); assert r.status_code == 200, r.json; tok[u] = {"Authorization": "Bearer " + r.json["token"]}

    reg("nandy", "Nandy Kumar")      # first account -> administrator
    reg("advocate1", "Asha Menon")   # member
    A, M = tok["nandy"], tok["advocate1"]
    for u, n, role in (("court_clerk", "District Court Clerk", "court"), ("police1", "Station House Officer", "police"), ("registry1", "Sub-Registrar", "registry")):
        assert c.post("/api/users", headers=A, json={"username": u, "full_name": n, "role": role, "password": PW}).status_code == 201
    assert c.post("/api/users", headers=A, json={"username": "efiling1", "full_name": "State e-Filing Gateway", "role": "efiling", "password": PW}).status_code == 201
    cases = [("Land title dispute - Anna Nagar", "Civil", "District Court"), ("State vs R. Kumar", "Legal", "High Court"), ("Online banking fraud", "Cyber", "Cyber Crime Court")]
    ids = [c.post("/api/cases", headers=M, json={"title": t, "category": cat, "court": ct}).json["id"] for t, cat, ct in cases]
    c.patch(f"/api/cases/{ids[2]}", headers=M, json={"status": "Pending"})
    today = date.today()
    for cid, d, t, ct in ((ids[0], 20, "Initial Hearing", "District Court"), (ids[1], 45, "Evidence Review", "High Court")):
        assert c.post("/api/hearings", headers=M, json={"case_id": cid, "title": t, "hearing_date": (today + timedelta(days=d)).isoformat(), "court": ct}).status_code == 201
    docs = [("Sale Deed - Plot 42", "Sale Deed", ids[0], ["SALE DEED", "This Deed is made between the Vendor and the Purchaser for Plot 42, Anna Nagar.", "The Vendor warrants clear title and shall pay indemnity for any defect in title.", "The District Court has jurisdiction over any dispute arising from this Deed."]),
            ("Petition - State vs R. Kumar", "Petition", ids[1], ["PETITION", "The Petitioner prays that the Respondent be directed to appear before this Court.", "The accused seeks bail pending trial; the Respondent opposes the bail application.", "The matter is adjourned to the next date of hearing."]),
            ("Affidavit - bank fraud", "Affidavit", ids[2], ["AFFIDAVIT", "I, the deponent, solemnly affirm that the statement of facts below is true.", "On 3 March an unauthorised transfer of 85000 rupees was made from my account.", "I request an injunction freezing the beneficiary account."])]
    for t, ty, cid, lines in docs:
        r = c.post("/api/documents", headers=M, data={"file": (io.BytesIO(pdf(t, lines)), t.split(" - ")[0].lower().replace(" ", "_") + ".pdf"), "title": t, "doc_type": ty, "case_id": cid}, content_type="multipart/form-data")
        assert r.status_code == 201, r.json
    for name, ty, cid, key, data in (("Digital Evidence - CCTV extract", "Digital File", ids[1], "cctv-key-001", b"CCTV frame hashes (demo)"),
                                     ("Document Evidence - bank statement", "Legal Document", ids[2], "bank-key-002", b"Statement lines (demo)"),
                                     ("Electronic Record - SMS log", "Electronic Record", ids[2], "sms-key-003", b"SMS log (demo)")):
        assert c.post("/api/evidence", headers=M, data={"name": name, "ev_type": ty, "case_id": cid, "key": key, "file": (io.BytesIO(data), "evidence.txt")}, content_type="multipart/form-data").status_code == 201
    chain = c.get("/api/chain/validate", headers=A).json
    print(f"Seeded. Ledger height {chain['height']}, valid={chain['valid']}")
    print(f"Accounts (password {PW}): nandy=admin, advocate1=member, court_clerk=court, police1=police, registry1=registry, efiling1=e-filing system (create its API key under Integrations)")
    print("Evidence keys: cctv-key-001 (EV-001), bank-key-002 (EV-002), sms-key-003 (EV-003)")


if __name__ == "__main__":
    main()
