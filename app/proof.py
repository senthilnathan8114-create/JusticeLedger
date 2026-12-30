"""Portable blockchain proof packages (format "jl-proof-v1") - verifiable OFFLINE by any court / registry system.

A package carries: the document's DOC_VERSION transaction, its Merkle inclusion path, the block header, the validator
node's Ed25519 signature over the block hash, and the institution's signature. A verifier with nothing but this JSON
(and optionally the file and the network's genesis.json) can check, without contacting Justice Ledger:
  1. the file's SHA-256 equals the hash in the transaction      4. the block hash meets proof-of-work and is signed
  2. the transaction hashes into the block's Merkle root           by a validator listed in the TRUSTED genesis
  3. the block header re-hashes to the claimed block hash       5. the institutional signature over the record is valid
Trust note: step 4 is only as strong as the validator list the verifier trusts. Pass the network genesis.json (its
validators) plus any validators added later (GET /api/node/info lists the current set).
"""
import base64, time
from .blockchain import canon, tx_id, verify_merkle_proof, hash_header, header_of, sig_ok

FORMAT = "jl-proof-v1"


def sig_payload(d):
    return canon({k: d[k] for k in ("doc_no", "version", "sha256", "uploader", "cid")})


def build_package(ledger, doc_no, version_row, network):
    tx = ledger.find_tx(version_row["block_index"], "DOC_VERSION", doc_no)
    if not tx:
        return None
    p = ledger.proof_for(version_row["block_index"], tx_id(tx))
    last = ledger.latest()
    return {"format": FORMAT, "network": network, "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "document": {"doc_no": doc_no, "version": version_row["version"], "sha256": tx["data"]["sha256"], "filename": tx["data"].get("filename"), "size": tx["data"].get("size")},
            "transaction": p["tx"], "tx_id": p["tx_id"], "merkle_proof": p["merkle_proof"],
            "block": {**p["block_header"], "hash": p["block_hash"], "signature": p["signature"]},
            "chain_head": {"height": ledger.height(), "head_hash": last["hash"]}}


def _chk(checks, name, ok, detail=""):
    checks.append({"check": name, "ok": bool(ok), "detail": detail})
    return ok


def verify_package(pkg, file_bytes=None, trusted_validators=None):
    """Pure function. trusted_validators: iterable of node_id hex strings from the verifier's own genesis (strongly recommended)."""
    checks = []
    try:
        if pkg.get("format") != FORMAT:                 # explicit raise: asserts are stripped under python -O
            raise AssertionError("unsupported package format")
        tx, blk, doc = pkg["transaction"], pkg["block"], pkg["document"]
        _chk(checks, "package format", True, FORMAT)
        _chk(checks, "transaction is a DOC_VERSION for this document", tx["type"] == "DOC_VERSION" and tx["ref"] == doc["doc_no"] and tx["data"]["version"] == doc["version"])
        _chk(checks, "document hash equals hash in transaction", tx["data"]["sha256"] == doc["sha256"], doc["sha256"][:16] + "...")
        if file_bytes is not None:
            import hashlib
            _chk(checks, "supplied file's SHA-256 equals the registered hash", hashlib.sha256(file_bytes).hexdigest() == doc["sha256"])
        _chk(checks, "transaction id matches", tx_id(tx) == pkg["tx_id"])
        _chk(checks, "Merkle proof: transaction is inside the block", verify_merkle_proof(pkg["tx_id"], pkg["merkle_proof"], blk["merkle_root"]))
        hdr = header_of(blk["index"], blk["timestamp"], blk["prev_hash"], blk["merkle_root"], blk["nonce"], blk["difficulty"], blk["validator"])
        _chk(checks, "block header re-hashes to the block hash", hash_header(hdr) == blk["hash"])
        _chk(checks, "proof-of-work satisfied", blk["hash"].startswith("0" * blk["difficulty"]))
        _chk(checks, "validator signature on block is valid", sig_ok(blk["validator"], blk["hash"], blk["signature"]), "validator " + blk["validator"][:16] + "...")
        if trusted_validators is not None:
            _chk(checks, "validator is in the trusted validator list", blk["validator"] in set(trusted_validators))
        _chk(checks, "institutional signature over the record is valid", _inst_ok(blk["validator"], tx["data"]))
        if tx["data"].get("uploader_sig"):
            from .usersign import verify as _uv
            _chk(checks, "uploader's personal signature is valid for the key recorded on-chain",
                 _uv(tx["data"]["uploader_pub"], sig_payload(tx["data"]), tx["data"]["uploader_sig"]),
                 "signer " + tx["data"]["uploader"] + " key " + tx["data"]["uploader_pub"][:16] + "... (account-to-key binding is held by the issuing node)")
    except (KeyError, TypeError, AssertionError, ValueError) as e:
        _chk(checks, "package is well-formed", False, f"{type(e).__name__}: {e}")
    return {"valid": bool(checks) and all(c["ok"] for c in checks), "checks": checks,
            "trust_note": "validator list supplied by verifier" if trusted_validators is not None else
                          "WARNING: no trusted validator list supplied - the validator identity is self-declared by the package; pass the network genesis.json"}


def _inst_ok(node_id, data):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(node_id)).verify(base64.b64decode(data["signature"]), sig_payload(data))
        return True
    except Exception:
        return False


def trusted_from_genesis(genesis_cfg):
    return [v["node_id"] for v in genesis_cfg.get("validators", [])]


def verify_disclosure_package(pkg, trusted_validators=None):
    """Offline check of a "jl-disclosure-v1" package: the embedded proof anchors the document's content_root on the
    chain, and every revealed line must hash up to that root."""
    from . import redaction
    try:
        if pkg.get("format") != redaction.FORMAT:
            raise AssertionError("unsupported package format")
        inner = verify_package(pkg["proof_package"], None, trusted_validators)
        checks = list(inner["checks"])
        data = pkg["proof_package"]["transaction"]["data"]
        _chk(checks, "content_root in disclosure equals the content_root recorded on-chain", bool(data.get("content_root")) and data.get("content_root") == pkg["content_root"], (pkg["content_root"] or "")[:16] + "...")
        _chk(checks, "disclosure refers to the same document version", pkg["doc_no"] == pkg["proof_package"]["document"]["doc_no"] and pkg["version"] == pkg["proof_package"]["document"]["version"])
        for r in redaction.verify_revealed(pkg["revealed"], pkg["content_root"]):
            _chk(checks, f"revealed line {r['index']} is genuine (hashes up to the on-chain root)", r["ok"])
        _chk(checks, "at least one line revealed", len(pkg["revealed"]) > 0)
    except (KeyError, TypeError, AssertionError, ValueError) as e:
        checks = [{"check": "package is well-formed", "ok": False, "detail": f"{type(e).__name__}: {e}"}]
        inner = {"trust_note": ""}
    return {"valid": bool(checks) and all(c["ok"] for c in checks), "checks": checks, "trust_note": inner["trust_note"]}
