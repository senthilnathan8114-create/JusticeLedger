"""Selective disclosure: prove a few lines of a document are genuine WITHOUT revealing the rest.

At upload the document text is split into lines; each line becomes a salted leaf
    leaf_i = SHA-256("JL-LEAF|" + salt_i + "|" + i + "|" + line_i)       salt_i = HMAC(secret, i)[:16]
and the leaves form a Merkle tree. Only the tree ROOT (`content_root`) is written to the blockchain inside the
document's DOC_VERSION transaction. To share a redacted extract the owner reveals chosen lines with their salts and
Merkle paths; a verifier recomputes the leaves, climbs to the root and checks it against the on-chain transaction.
Hidden lines stay hidden: their salted leaves cannot be guessed. (This is selective disclosure, not zero-knowledge:
a revealed line's position and the total line count are visible.)"""
import hashlib, hmac, re
from .blockchain import sha256_hex, _pair, verify_merkle_proof

FORMAT = "jl-disclosure-v1"
MAX_CHUNKS = 256


def split_chunks(text: str) -> list:
    lines = [re.sub(r"\s+", " ", l).strip() for l in (text or "").splitlines()]
    lines = [l for l in lines if l]
    if len(lines) > MAX_CHUNKS:
        lines = lines[:MAX_CHUNKS - 1] + [" ".join(lines[MAX_CHUNKS - 1:])]
    return lines


def salt_for(secret: bytes, i: int) -> bytes:
    return hmac.new(secret, b"jl-chunk-salt|" + str(i).encode(), hashlib.sha256).digest()[:16]


def leaf_hash(salt: bytes, i: int, text: str) -> str:
    return sha256_hex(b"JL-LEAF|" + salt + b"|" + str(i).encode() + b"|" + text.encode("utf8"))


def _layers(leaves):
    layer, out = list(leaves), []
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        out.append(layer)
        layer = [_pair(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return out, layer[0]


def leaves_of(secret, chunks):
    return [leaf_hash(salt_for(secret, i), i, c) for i, c in enumerate(chunks)]


def root_of(leaves):
    return _layers(leaves)[1] if leaves else None


def path_for(leaves, index):
    layers, _ = _layers(leaves)
    proof, i = [], index
    for layer in layers:
        sib = i ^ 1
        proof.append({"hash": layer[sib], "side": "right" if sib > i else "left"})
        i //= 2
    return proof


def reveal(secret, chunks, indexes):
    leaves = leaves_of(secret, chunks)
    out = []
    for i in sorted(set(indexes)):
        out.append({"index": i, "text": chunks[i], "salt": salt_for(secret, i).hex(), "proof": path_for(leaves, i)})
    return out


def verify_revealed(revealed, root):
    """Pure check of revealed lines against a Merkle root. Returns per-line results."""
    res = []
    for r in revealed:
        try:
            lf = leaf_hash(bytes.fromhex(r["salt"]), int(r["index"]), r["text"])
            res.append({"index": r["index"], "ok": verify_merkle_proof(lf, r["proof"], root)})
        except (KeyError, ValueError, TypeError):
            res.append({"index": r.get("index"), "ok": False})
    return res
