"""Key management: versioned master keys, sealing (AES-256-GCM key wrap), rotation, and Shamir secret sharing.

Design: files are encrypted with a random per-file data key (DEK). The DEK is *sealed* under the current master key
and stored beside the file. Rotating the master key only re-seals small DEKs, so the encrypted file bytes - and
therefore the content addresses already recorded on the blockchain - never change.

Recovery: the master key can be split into n Shamir shares (any k rebuild it, fewer than k reveal nothing),
held by different officials. This module has no network access and never logs key material.
"""
import json, os, secrets
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .blockchain import sha256_hex

PRIME = 2 ** 521 - 1          # Mersenne prime, comfortably larger than a 256-bit key


class KeyError_(Exception):
    pass


class KeyRing:
    def __init__(self, directory, create=True):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.index = self.dir / "keyring.json"
        if create and not self.index.exists():
            self._write_key(1, secrets.token_bytes(32))
            self._save({"current": 1, "keys": [1]})

    def _save(self, d):
        self.index.write_text(json.dumps(d))

    def _load(self):
        return json.loads(self.index.read_text())

    def _write_key(self, kid, key):
        from .config import write_private
        write_private(self.dir / f"k{kid}.key", key, overwrite=True)      # owner-only from creation (no write-then-chmod window)

    # ---- keys
    def key(self, kid) -> bytes:
        p = self.dir / f"k{kid}.key"
        if not p.exists():
            raise KeyError_(f"master key version {kid} not available")
        return p.read_bytes()

    @property
    def current_id(self):
        return self._load()["current"]

    def current(self):
        return self.current_id, self.key(self.current_id)

    def key_ids(self):
        return list(self._load()["keys"])

    @staticmethod
    def commitment_of(key: bytes) -> str:
        """Public fingerprint of a key (double SHA-256) - safe to publish on the blockchain."""
        return sha256_hex(sha256_hex(key).encode())

    def commitment(self, kid=None):
        return self.commitment_of(self.key(kid or self.current_id))

    def rotate(self) -> int:
        d = self._load()
        kid = max(d["keys"]) + 1
        self._write_key(kid, secrets.token_bytes(32))
        d["keys"].append(kid)
        d["current"] = kid
        self._save(d)
        return kid

    def retire_all_but_current(self):
        d = self._load()
        for kid in d["keys"]:
            if kid != d["current"]:
                (self.dir / f"k{kid}.key").unlink(missing_ok=True)
        d["keys"] = [d["current"]]
        self._save(d)

    def install(self, kid: int, key: bytes):
        """Restore a recovered key (used by keytool.py recover)."""
        self._write_key(kid, key)
        d = self._load() if self.index.exists() else {"current": kid, "keys": []}
        if kid not in d["keys"]:
            d["keys"].append(kid)
        d["current"] = max(d["keys"])
        self._save(d)

    # ---- sealing
    def seal(self, data: bytes) -> bytes:
        kid, key = self.current()
        nonce = os.urandom(12)
        return kid.to_bytes(4, "big") + nonce + AESGCM(key).encrypt(nonce, data, None)

    def unseal(self, blob: bytes) -> bytes:
        kid = int.from_bytes(blob[:4], "big")
        try:
            return AESGCM(self.key(kid)).decrypt(blob[4:16], blob[16:], None)
        except KeyError_:
            raise
        except Exception as e:
            raise KeyError_("sealed data failed authentication") from e

    def sealed_with(self, blob: bytes) -> int:
        return int.from_bytes(blob[:4], "big")

    def reseal(self, blob: bytes) -> bytes:
        return self.seal(self.unseal(blob))


# ------------------------------------------------------------------ Shamir secret sharing over GF(PRIME)
def _eval(coeffs, x):
    y = 0
    for c in reversed(coeffs):
        y = (y * x + c) % PRIME
    return y


def split_secret(secret: bytes, n: int, k: int, kid: int = 1) -> list:
    if not (2 <= k <= n <= 255):
        raise ValueError("need 2 <= threshold <= shares <= 255")
    s = int.from_bytes(secret, "big")
    if s >= PRIME:
        raise ValueError("secret too large")
    coeffs = [s] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    return [f"JLSHARE-{kid}-{k}-{x}-{_eval(coeffs, x):x}" for x in range(1, n + 1)]


def recover_secret(shares: list) -> tuple:
    """Returns (kid, 32-byte secret). Raises ValueError if shares are malformed/inconsistent/too few."""
    pts, kids, ks = [], set(), set()
    for sh in shares:
        parts = sh.strip().split("-")
        if len(parts) != 5 or parts[0] != "JLSHARE":
            raise ValueError("malformed share")
        kids.add(int(parts[1])); ks.add(int(parts[2]))
        pts.append((int(parts[3]), int(parts[4], 16)))
    if len(kids) != 1 or len(ks) != 1:
        raise ValueError("shares belong to different keys or thresholds")
    if len({x for x, _ in pts}) != len(pts):
        raise ValueError("duplicate share")
    k = ks.pop()
    if len(pts) < k:
        raise ValueError(f"need at least {k} shares, got {len(pts)}")
    pts = pts[:k]
    total = 0
    for i, (xi, yi) in enumerate(pts):
        num = den = 1
        for j, (xj, _) in enumerate(pts):
            if i != j:
                num = (num * -xj) % PRIME
                den = (den * (xi - xj)) % PRIME
        total = (total + yi * num * pow(den, -1, PRIME)) % PRIME
    if total >= 2 ** 256:
        raise ValueError("shares inconsistent (wrong or corrupted shares)")
    return kids.pop(), total.to_bytes(32, "big")
