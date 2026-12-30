"""Per-user digital signatures. Each account owns an Ed25519 key pair; the private key is sealed under the master key
(custodial: the server signs on the user's behalf after authentication). Uploads and approvals are signed by the person
as well as by the institution, so the ledger records WHO vouched for a document, not just which server stored it.
Honest scope: this is not a CCA-licensed e-Sign / DSC certificate - it proves origin within this network only."""
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization


def ensure_keys(db, ring, user) -> str:
    row = db.execute("SELECT sign_pub FROM users WHERE id=?", (user["id"],)).fetchone()
    if row and row["sign_pub"]:
        return row["sign_pub"]
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    db.execute("UPDATE users SET sign_pub=?, sign_priv_enc=? WHERE id=?", (pub, ring.seal(raw), user["id"]))
    return pub


def sign(db, ring, user, payload: bytes):
    """Returns (public_key_hex, signature_b64)."""
    pub = ensure_keys(db, ring, user)
    blob = db.execute("SELECT sign_priv_enc FROM users WHERE id=?", (user["id"],)).fetchone()["sign_priv_enc"]
    priv = Ed25519PrivateKey.from_private_bytes(ring.unseal(bytes(blob)))
    return pub, base64.b64encode(priv.sign(payload)).decode()


def verify(pub_hex: str, payload: bytes, sig_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(base64.b64decode(sig_b64), payload)
        return True
    except Exception:
        return False
