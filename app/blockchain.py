"""SHA-256 hash-chained blockchain (private / permissioned ledger) - version 2.

Block header = {index, timestamp, prev_hash, merkle_root, nonce, difficulty, validator}
block.hash   = SHA-256(canonical JSON of header)
block.signature = Ed25519 signature (by the validator node) over the block hash

* Merkle root: SHA-256 binary tree over transaction hashes; inclusion proofs let anyone prove a transaction is in a block.
* Proof-of-Authority: once the genesis block names validators, every later block must be signed by a node in the
  validator set (the set evolves through VALIDATOR_ADD / VALIDATOR_REMOVE transactions on the chain itself).
  With an empty validator set the ledger runs in "open" mode (single node / unit tests).
* Light proof-of-work is kept as an anti-spam throttle.
* Consensus between nodes: longest valid chain wins (see network.py).
Only hashes and metadata go on-chain - never file content.
"""
import hashlib, json, sqlite3, threading, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_LOCK = threading.Lock()
GENESIS_PREV = "0" * 64


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def tx_id(tx: dict) -> str:
    return sha256_hex(canon(tx))


def _pair(a, b):
    return sha256_hex((a + b).encode())


def merkle_root(txs: list) -> str:
    layer = [tx_id(t) for t in txs] or [sha256_hex(b"")]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [_pair(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def merkle_proof(txs: list, index: int) -> list:
    """Sibling path proving txs[index] is under merkle_root(txs)."""
    layer, proof, i = [tx_id(t) for t in txs], [], index
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        sib = i ^ 1
        proof.append({"hash": layer[sib], "side": "right" if sib > i else "left"})
        layer = [_pair(layer[j], layer[j + 1]) for j in range(0, len(layer), 2)]
        i //= 2
    return proof


def verify_merkle_proof(leaf: str, proof: list, root: str) -> bool:
    h = leaf
    for p in proof:
        h = _pair(h, p["hash"]) if p["side"] == "right" else _pair(p["hash"], h)
    return h == root


def header_of(idx, ts, prev_hash, mroot, nonce, difficulty, validator="") -> dict:
    return {"index": idx, "timestamp": ts, "prev_hash": prev_hash, "merkle_root": mroot,
            "nonce": nonce, "difficulty": difficulty, "validator": validator}


def hash_header(h: dict) -> str:
    return sha256_hex(canon(h))


def build_block(idx, prev_hash, txs, difficulty, ts, validator="", signer=None) -> dict:
    mroot = merkle_root(txs)
    prefix, nonce = "0" * difficulty, 0
    while True:
        h = hash_header(header_of(idx, ts, prev_hash, mroot, nonce, difficulty, validator))
        if h.startswith(prefix):
            break
        nonce += 1
    sig = signer.sign(bytes.fromhex(h)).hex() if signer is not None else ""
    return {"index": idx, "timestamp": ts, "prev_hash": prev_hash, "merkle_root": mroot, "nonce": nonce,
            "difficulty": difficulty, "validator": validator, "hash": h, "signature": sig, "txs": txs}


def node_id_of(private_key) -> str:
    from cryptography.hazmat.primitives import serialization
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sig_ok(node_id: str, block_hash: str, signature: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(node_id)).verify(bytes.fromhex(signature), bytes.fromhex(block_hash))
        return True
    except Exception:
        return False


def make_genesis(config: dict) -> dict:
    """Deterministic genesis: every node of a network that shares `config` derives the identical block."""
    vals = sorted(({"node_id": v["node_id"], "name": v.get("name", "")} for v in config.get("validators", [])),
                  key=lambda v: v["node_id"])
    tx = {"type": "GENESIS", "ref": config.get("network", "justice-ledger"), "actor": "system", "ts": 0,
          "data": {"network": config.get("network", "justice-ledger"), "validators": vals}}
    return build_block(0, GENESIS_PREV, [tx], 0, 0.0, "genesis", None)  # float ts: SQLite REAL round-trips 0 as 0.0


def _apply_validator_txs(vset: set, txs: list):
    for t in txs:
        if t.get("type") == "VALIDATOR_ADD":
            vset.add(t["data"]["node_id"])
        elif t.get("type") == "VALIDATOR_REMOVE":
            vset.discard(t["data"]["node_id"])


def validate_blocks(blocks: list) -> dict:
    """Pure validation of a list of block dicts (index 0 = genesis). Returns {valid, height, errors, validators}."""
    errors, prev, vset = [], None, set()
    for b in blocks:
        i = b["index"]
        if prev is None:
            if b["prev_hash"] != GENESIS_PREV:
                errors.append({"block": i, "error": "genesis prev_hash invalid"})
            g = b["txs"][0] if b["txs"] else {}
            if g.get("type") == "GENESIS":
                vset = {v["node_id"] for v in g["data"].get("validators", [])}
        else:
            if i != prev["index"] + 1:
                errors.append({"block": i, "error": "index gap"})
            if b["prev_hash"] != prev["hash"]:
                errors.append({"block": i, "error": "prev_hash does not match previous block hash"})
        if merkle_root(b["txs"]) != b["merkle_root"]:
            errors.append({"block": i, "error": "merkle root mismatch (transactions altered)"})
        rec = hash_header(header_of(i, b["timestamp"], b["prev_hash"], b["merkle_root"], b["nonce"], b["difficulty"], b.get("validator", "")))
        if rec != b["hash"]:
            errors.append({"block": i, "error": "block hash mismatch (header altered)"})
        elif not b["hash"].startswith("0" * b["difficulty"]):
            errors.append({"block": i, "error": "proof-of-work not satisfied"})
        if prev is not None and vset:
            v = b.get("validator", "")
            if v not in vset:
                errors.append({"block": i, "error": "block signed by a node that is not an authorised validator"})
            elif not sig_ok(v, b["hash"], b.get("signature", "")):
                errors.append({"block": i, "error": "validator signature invalid"})
        _apply_validator_txs(vset, b["txs"])
        prev = b
    return {"valid": not errors, "height": len(blocks), "errors": errors, "validators": sorted(vset)}


class Ledger:
    GENESIS_PREV = GENESIS_PREV

    def __init__(self, db, difficulty=3, signer=None, genesis=None, on_block=None):
        self.db, self.difficulty, self.signer, self.on_block = db, difficulty, signer, on_block
        self.node_id = node_id_of(signer) if signer is not None else ""
        self.genesis_config = genesis or {"network": "justice-ledger", "validators": []}
        self.ensure_genesis()

    # ---- row helpers
    @staticmethod
    def _row(r):
        return None if r is None else {
            "index": r["idx"], "timestamp": r["ts"], "prev_hash": r["prev_hash"], "merkle_root": r["merkle_root"],
            "nonce": r["nonce"], "difficulty": r["difficulty"], "validator": r["validator"] or "",
            "signature": r["signature"] or "", "hash": r["hash"], "txs": json.loads(r["txs"])}

    def _insert(self, b):
        self.db.execute("INSERT INTO blocks(idx,ts,prev_hash,merkle_root,nonce,difficulty,validator,signature,txs,hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (b["index"], b["timestamp"], b["prev_hash"], b["merkle_root"], b["nonce"], b["difficulty"],
                         b.get("validator", ""), b.get("signature", ""), json.dumps(b["txs"], sort_keys=True), b["hash"]))

    def latest(self):
        return self._row(self.db.execute("SELECT * FROM blocks ORDER BY idx DESC LIMIT 1").fetchone())

    def get(self, idx):
        return self._row(self.db.execute("SELECT * FROM blocks WHERE idx=?", (idx,)).fetchone())

    def height(self):
        return self.db.execute("SELECT COUNT(*) c FROM blocks").fetchone()["c"]

    def blocks_from(self, start=0, limit=200):
        return [self._row(r) for r in self.db.execute("SELECT * FROM blocks WHERE idx>=? ORDER BY idx LIMIT ?", (start, limit)).fetchall()]

    def all_blocks(self):
        return [self._row(r) for r in self.db.execute("SELECT * FROM blocks ORDER BY idx").fetchall()]

    def ensure_genesis(self):
        """Create block 0 exactly once. Two requests (or two processes) arriving at a brand-new database used to both try
        and one crashed on the UNIQUE index; now the check is repeated under the lock and a lost race is simply accepted."""
        if self.height() == 0:
            with _LOCK:
                if self.height() == 0:
                    try:
                        self._insert(make_genesis(self.genesis_config))
                    except sqlite3.IntegrityError:
                        if self.height() == 0:
                            raise

    # ---- validator set (read from the chain itself)
    def validator_set(self) -> set:
        vset, rows = set(), self.db.execute(
            "SELECT idx, txs FROM blocks WHERE idx=0 OR txs LIKE '%VALIDATOR_ADD%' OR txs LIKE '%VALIDATOR_REMOVE%' ORDER BY idx").fetchall()
        for r in rows:
            txs = json.loads(r["txs"])
            if r["idx"] == 0 and txs and txs[0].get("type") == "GENESIS":
                vset = {v["node_id"] for v in txs[0]["data"].get("validators", [])}
            _apply_validator_txs(vset, txs)
        return vset

    def can_write(self) -> bool:
        vset = self.validator_set()
        return not vset or self.node_id in vset

    # ---- writing blocks
    def append(self, txs: list) -> dict:
        """Mine+sign one block holding `txs`. Serialised so concurrent requests cannot fork the chain."""
        txs = [dict(t, ts=t.get("ts") or round(time.time(), 3)) for t in txs]
        with _LOCK:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                vset = self.validator_set()
                if vset and self.node_id not in vset:
                    raise PermissionError("this node is not an authorised validator on the network")
                last = self.latest()
                block = build_block(last["index"] + 1, last["hash"], txs, self.difficulty, time.time(),
                                    self.node_id, self.signer)
                self._insert(block)
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        if self.on_block:
            try:
                self.on_block(block)
            except Exception:
                pass  # replication is best-effort; peers catch up via sync
        return block

    def record(self, tx_type, ref, data, actor="system") -> dict:
        tx = {"type": tx_type, "ref": ref, "data": data, "actor": actor}
        block = self.append([tx])
        return {"block_index": block["index"], "tx_id": tx_id(block["txs"][0]), "block_hash": block["hash"]}

    def try_append_block(self, block: dict):
        """Accept ONE block from a peer if it extends our head and is fully valid. Returns (ok, reason)."""
        with _LOCK:
            last = self.latest()
            if block["index"] != last["index"] + 1:
                return False, "behind" if block["index"] > last["index"] + 1 else "stale"
            if block["prev_hash"] != last["hash"]:
                return False, "fork"
            vset = self.validator_set()
            res = validate_blocks_with(last, block, vset)
            if not res["valid"]:
                return False, "invalid: " + "; ".join(e["error"] for e in res["errors"])
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._insert(block)
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
            return True, "accepted"

    def replace_chain(self, blocks: list) -> int:
        """Adopt a fully validated candidate chain (same genesis). Returns the index where it diverged."""
        res = validate_blocks(blocks)
        if not res["valid"]:
            raise ValueError("candidate chain invalid: " + "; ".join(e["error"] for e in res["errors"][:3]))
        mine = self.all_blocks()
        if not mine or blocks[0]["hash"] != mine[0]["hash"]:
            raise ValueError("candidate chain has a different genesis (different network)")
        fork = 0
        # compare full block contents (not just stored hashes): a tampered row can keep its old hash field
        while fork < len(mine) and fork < len(blocks) and canon(mine[fork]) == canon(blocks[fork]):
            fork += 1
        with _LOCK:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("DELETE FROM blocks WHERE idx>=?", (fork,))
                for b in blocks[fork:]:
                    self._insert(b)
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return fork

    # ---- queries
    def find_tx(self, block_index, tx_type=None, ref=None):
        b = self.get(block_index)
        if not b:
            return None
        for t in b["txs"]:
            if (tx_type is None or t["type"] == tx_type) and (ref is None or t["ref"] == ref):
                return t
        return None

    def find_all(self, tx_type, ref):
        out = []
        for r in self.db.execute("SELECT idx, txs FROM blocks WHERE txs LIKE ? ORDER BY idx", (f"%{tx_type}%",)).fetchall():
            for t in json.loads(r["txs"]):
                if t["type"] == tx_type and t["ref"] == ref:
                    out.append({"block_index": r["idx"], "tx": t})
        return out

    def find_by_sha(self, sha):
        """Blocks holding a DOC_VERSION or EVIDENCE_REGISTER transaction for this SHA-256."""
        out = []
        for r in self.db.execute("SELECT idx, txs, hash FROM blocks WHERE txs LIKE ? ORDER BY idx", (f"%{sha}%",)).fetchall():
            for t in json.loads(r["txs"]):
                d = t.get("data", {})
                if t["type"] in ("DOC_VERSION", "EVIDENCE_REGISTER") and sha in (d.get("sha256"), d.get("file_sha256")):
                    out.append({"block_index": r["idx"], "block_hash": r["hash"], "type": t["type"], "ref": t["ref"], "tx_id": tx_id(t)})
        return out

    def proof_for(self, block_index, txid):
        b = self.get(block_index)
        if not b:
            return None
        for i, t in enumerate(b["txs"]):
            if tx_id(t) == txid:
                hdr = {k: b[k] for k in ("index", "timestamp", "prev_hash", "merkle_root", "nonce", "difficulty", "validator")}
                return {"tx": t, "tx_id": txid, "merkle_proof": merkle_proof(b["txs"], i), "block_header": hdr,
                        "block_hash": b["hash"], "signature": b["signature"]}
        return None

    def validate(self):
        return validate_blocks(self.all_blocks())


def validate_blocks_with(prev_block, block, vset) -> dict:
    """Validate a single new block against known predecessor + current validator set."""
    errors = []
    if block["prev_hash"] != prev_block["hash"]:
        errors.append({"block": block["index"], "error": "prev_hash mismatch"})
    if merkle_root(block["txs"]) != block["merkle_root"]:
        errors.append({"block": block["index"], "error": "merkle root mismatch"})
    rec = hash_header(header_of(block["index"], block["timestamp"], block["prev_hash"], block["merkle_root"], block["nonce"], block["difficulty"], block.get("validator", "")))
    if rec != block["hash"]:
        errors.append({"block": block["index"], "error": "block hash mismatch"})
    elif not block["hash"].startswith("0" * block["difficulty"]):
        errors.append({"block": block["index"], "error": "proof-of-work not satisfied"})
    if vset:  # open mode (no validators named in genesis) skips the authority check
        if block.get("validator", "") not in vset:
            errors.append({"block": block["index"], "error": "block signed by a node that is not an authorised validator"})
        elif not sig_ok(block["validator"], block["hash"], block.get("signature", "")):
            errors.append({"block": block["index"], "error": "validator signature invalid"})
    return {"valid": not errors, "errors": errors}
