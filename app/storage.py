"""Phase 3 (v2) - encrypted, content-addressed file vault with pluggable backends.

put(): file -> AES-256-GCM with a random per-file key (DEK) -> blob stored in the backend -> DEK sealed under the
master key and kept in <cid>.meta together with the blob's SHA-256. get() re-checks that SHA-256 and the GCM tag,
so any altered byte is caught. Backends:
  * LocalBackend - CID = "jl" + SHA-256(blob), files in the data directory (default).
  * IPFSBackend  - blob is added to a real IPFS node through its HTTP API (CID returned by IPFS).
Only ciphertext ever leaves the server, and keys never go to IPFS.
"""
import json, os, urllib.parse, urllib.request, uuid
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .blockchain import sha256_hex


class IntegrityError(Exception):
    pass


class LocalBackend:
    name = "local"

    def __init__(self, root):
        self.root = Path(root)

    def put(self, blob: bytes) -> str:
        cid = "jl" + sha256_hex(blob)
        (self.root / cid).write_bytes(blob)
        return cid

    def get(self, cid: str) -> bytes:
        p = self.root / cid
        if not p.exists():
            raise IntegrityError("file missing from vault")
        return p.read_bytes()


class IPFSBackend:
    """Minimal client for the Kubo (go-ipfs) HTTP RPC API: /api/v0/add and /api/v0/cat."""
    name = "ipfs"

    def __init__(self, api_url, timeout=30):
        if not api_url.startswith(("http://", "https://")):          # operator-set env var, but never allow file:// etc.
            raise ValueError("JL_IPFS_API must be an http(s) URL")
        self.api, self.timeout = api_url.rstrip("/"), timeout

    def put(self, blob: bytes) -> str:
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + blob + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(self.api + "/api/v0/add?pin=true&cid-version=1", data=body, method="POST",
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:   # nosec B310 - scheme checked in __init__
            return json.loads(r.read().decode().strip().splitlines()[-1])["Hash"]

    def get(self, cid: str) -> bytes:
        req = urllib.request.Request(f"{self.api}/api/v0/cat?arg={urllib.parse.quote(cid, safe='')}", method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:   # nosec B310
                return r.read()
        except Exception as e:
            raise IntegrityError(f"could not fetch from IPFS: {e}") from e


class Vault:
    def __init__(self, root: Path, keyring, backend=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.keyring = keyring
        self.backend = backend or LocalBackend(self.root)

    def _meta(self, cid):
        return self.root / f"{cid}.meta"

    def put(self, data: bytes) -> str:
        dek, nonce = os.urandom(32), os.urandom(12)
        blob = nonce + AESGCM(dek).encrypt(nonce, data, None)
        cid = self.backend.put(blob)
        self._meta(cid).write_text(json.dumps({"sealed_dek": self.keyring.seal(dek).hex(), "blob_sha256": sha256_hex(blob),
                                               "backend": self.backend.name}))
        return cid

    def get(self, cid: str) -> bytes:
        mp = self._meta(cid)
        if not mp.exists():
            raise IntegrityError("file missing from vault")
        meta = json.loads(mp.read_text())
        blob = self.backend.get(cid)
        if sha256_hex(blob) != meta["blob_sha256"]:
            raise IntegrityError("stored bytes do not match their recorded hash (file altered)")
        try:
            dek = self.keyring.unseal(bytes.fromhex(meta["sealed_dek"]))
            return AESGCM(dek).decrypt(blob[:12], blob[12:], None)
        except Exception as e:
            raise IntegrityError("authenticated decryption failed") from e

    def rewrap_all(self) -> int:
        """After a master-key rotation: re-seal every file's DEK under the current key. File bytes/CIDs unchanged."""
        n = 0
        for mp in self.root.glob("*.meta"):
            meta = json.loads(mp.read_text())
            meta["sealed_dek"] = self.keyring.reseal(bytes.fromhex(meta["sealed_dek"])).hex()
            mp.write_text(json.dumps(meta))
            n += 1
        return n

    def key_versions_in_use(self) -> set:
        return {self.keyring.sealed_with(bytes.fromhex(json.loads(mp.read_text())["sealed_dek"])) for mp in self.root.glob("*.meta")}
