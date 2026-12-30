"""Proof-of-ownership step for uploads. Before a document is registered the uploader must (1) re-authenticate (password,
plus authenticator code if enabled) and (2) accept a declaration that they hold the ORIGINAL. The declaration is bound to the
file's SHA-256 and signed with the uploader's own key; the signed attestation is written into the block with the document.
Honest scope: software cannot prove that a paper original exists. This creates a signed, re-authenticated, non-repudiable
statement of ownership on the ledger (so a false claim is attributable), alongside the forgery screening and duplicate check."""

from werkzeug.security import check_password_hash
from . import audit, lockout, usersign
from .auth import otp_check
from .blockchain import canon


DECLARATION = ("I declare that I lawfully hold the original of this document, that the uploaded file is a true and unaltered "
               "copy of it, and that I understand this declaration is signed and recorded permanently on the ledger.")


def payload(sha, username, issued_by, reference, ts):
    return canon({"declaration": DECLARATION, "sha256": sha, "owner": username, "issued_by": issued_by, "reference": reference, "at": ts})


def attest(db, ring, user, f, sha):
    """Returns (attestation_dict, None) or (None, (message, http_status))."""
    if str(f.get("declare", "")).lower() not in ("1", "true", "on", "yes"):
        return None, ("tick the ownership declaration to continue", 400)
    row = db.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
    if lockout.retry_after(db, row):
        return None, ("this location is temporarily locked out after repeated failed attempts - try again later", 429)
    pw_ok = check_password_hash(row["pw_hash"], f.get("password") if isinstance(f.get("password"), str) else "")
    otp_ok = True
    if pw_ok and row["otp_enabled"] and row["otp_secret"]:
        otp_ok = otp_check(db, ring, row, f.get("otp"), consume=False)
    if not (pw_ok and otp_ok):
        lockout.fail(db, row)
        audit.log(db, user, "OWNERSHIP_REAUTH_FAILED", "upload blocked")
        return None, ("re-authentication failed: wrong password" + (" or authenticator code" if row["otp_enabled"] else ""), 401)
    lockout.succeed(db, row)
    issued_by, reference, ts = (f.get("issued_by") or "").strip()[:120], (f.get("reference") or "").strip()[:60], audit.now_iso()
    pub, sig = usersign.sign(db, ring, user, payload(sha, user["username"], issued_by, reference, ts))
    return {"declaration": DECLARATION, "issued_by": issued_by, "reference": reference, "at": ts, "pub": pub, "sig": sig,
            "reauth": "password+otp" if row["otp_enabled"] else "password"}, None


def verify(att, sha, username):
    return bool(att) and usersign.verify(att.get("pub", ""), payload(sha, username, att.get("issued_by", ""), att.get("reference", ""), att.get("at", "")), att.get("sig", ""))
