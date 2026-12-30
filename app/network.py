"""Multi-node permissioned network: replication, cross-checking and repair of the ledger.

Every organisation (court, police, registry, ...) can run its own node. Nodes are Ed25519-identified; only nodes
named as validators on the chain may sign blocks or talk to peer endpoints (requests are signed + timestamped).
  * broadcast  - a new block is pushed to all peers; a lagging peer is caught up automatically
  * audit      - compare my chain with each peer's: in_sync / behind / ahead / diverged (+ first diverging block)
  * heal       - adopt the longest valid chain; on an equal-length conflict adopt a strict majority, else report
                 the conflict (with only two nodes a tie cannot be resolved automatically)
Consensus is proof-of-authority + longest-valid-chain. It is NOT Byzantine-fault-tolerant: it assumes the named
validators are organisations that do not collude to rewrite history.
"""
import hashlib, json, secrets, time, urllib.request, urllib.error
from .blockchain import canon, validate_blocks, node_id_of

SKEW_SECONDS = 120


def _signed_string(ts, method, path, body, nonce):
    """What a node signs: time, method, path, a hash of the BODY and a one-time nonce. The body used to be outside the signature,
    so anyone who could intercept a request (peers may talk plain http) could swap its payload and keep the signature, and a
    captured request could be replayed for the whole clock-skew window."""
    body_hash = hashlib.sha256(canon(body)).hexdigest() if body is not None else ""
    return f"{ts}|{method}|{path.split('?')[0]}|{body_hash}|{nonce}".encode()


def sign_headers(signer, method, path, body=None):
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    return {"X-Node-Id": node_id_of(signer), "X-Node-Ts": ts, "X-Node-Nonce": nonce,
            "X-Node-Sig": signer.sign(_signed_string(ts, method, path, body, nonce)).hex()}


def check_peer_headers(headers, method, path, validator_set, body=None, first_use=None):
    """Returns the caller's node_id if the signed request is valid, authorised and NOT a replay.
    `first_use(node_id, nonce, expires)` must return True only the first time a nonce is presented."""
    nid, ts, sig, nonce = (headers.get("X-Node-Id", ""), headers.get("X-Node-Ts", ""), headers.get("X-Node-Sig", ""),
                           headers.get("X-Node-Nonce", ""))
    if not (nid and ts.isdigit() and sig and 16 <= len(nonce) <= 64) or abs(time.time() - int(ts)) > SKEW_SECONDS or nid not in validator_set:
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(nid)).verify(bytes.fromhex(sig), _signed_string(ts, method, path, body, nonce))
    except Exception:
        return None
    if first_use is not None and not first_use(nid, nonce, int(ts) + 2 * SKEW_SECONDS):      # valid signature, but seen before: replay
        return None
    return nid


def http_transport(url, method, path, headers, body, timeout=5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url.rstrip("/") + path, data=data, method=method,
                                 headers={**headers, **({"Content-Type": "application/json"} if data else {})})
    try:
        from .interop import NO_REDIRECT_OPENER, safe_url
        bad = safe_url(url)
        if bad:
            return 0, {"error": bad}
        with NO_REDIRECT_OPENER.open(req, timeout=timeout) as r:      # nosec B310 - http(s) only, link-local blocked, no redirects
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except (urllib.error.URLError, OSError, ValueError):
        return 0, {}


class Net:
    """Bound to one node: its ledger, signing key, peer list and transport."""
    def __init__(self, ledger, signer, db, transport):
        self.ledger, self.signer, self.db, self.transport = ledger, signer, db, transport

    def peers(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM peers ORDER BY id").fetchall()]

    def call(self, url, method, path, body=None):
        try:
            return self.transport(url, method, path, sign_headers(self.signer, method, path, body), body)
        except Exception as e:
            return 0, {"error": f"unreachable: {type(e).__name__}"}

    # ---- push replication
    def broadcast(self, block):
        for p in self.peers():
            st, d = self.call(p["url"], "POST", "/api/node/receive", {"block": block})
            if st == 200 and d.get("status") == "behind":   # peer missed earlier blocks: send them in order, in chunks
                h = d.get("height", 0)
                while h < self.ledger.height():
                    chunk = self.ledger.blocks_from(h, 200)
                    for b in chunk:
                        st2, d2 = self.call(p["url"], "POST", "/api/node/receive", {"block": b})
                        if st2 != 200 or d2.get("status") != "accepted":
                            break
                    h2 = d2.get("height", h) if chunk else h
                    if h2 <= h:
                        break
                    h = h2

    # ---- pull
    def fetch_chain(self, url):
        blocks, start = [], 0
        while True:
            st, d = self.call(url, "GET", f"/api/node/blocks?from={start}&limit=200")
            if st != 200:
                return None, d.get("error", f"HTTP {st}")
            got = d.get("blocks", [])
            blocks += got
            if len(got) < 200:
                return blocks, None
            start += len(got)

    def survey(self):
        """Fetch + validate every peer's chain. Returns list of dicts with per-peer facts."""
        mine = self.ledger.all_blocks()
        out = []
        for p in self.peers():
            blocks, e = self.fetch_chain(p["url"])
            if blocks is None:
                out.append({"peer": p["url"], "name": p["name"], "status": "unreachable", "detail": e}); continue
            v = validate_blocks(blocks) if blocks else {"valid": False, "errors": [{"error": "empty chain"}]}
            row = {"peer": p["url"], "name": p["name"], "height": len(blocks), "head": blocks[-1]["hash"] if blocks else None,
                   "valid": v["valid"], "blocks": blocks}
            if not v["valid"]:
                row.update(status="invalid_chain", detail=v["errors"][:3])
            else:
                n = 0
                while n < len(mine) and n < len(blocks) and mine[n]["hash"] == blocks[n]["hash"]:
                    n += 1
                row["common"] = n
                if n == 0:
                    row.update(status="different_network", first_divergence=0)
                elif n == len(mine) == len(blocks):
                    row["status"] = "in_sync"
                elif n == len(blocks):
                    row["status"] = "behind"       # peer is missing my newest blocks
                elif n == len(mine):
                    row["status"] = "ahead"        # peer has blocks I lack
                else:
                    row.update(status="diverged", first_divergence=n)
            out.append(row)
        return out

    def audit(self):
        local = self.ledger.validate()
        rows = [{k: v for k, v in r.items() if k != "blocks"} for r in self.survey()]
        return {"local": {"height": local["height"], "valid": local["valid"], "errors": local["errors"][:5],
                          "head": self.ledger.latest()["hash"]}, "peers": rows,
                "all_in_sync": local["valid"] and all(r["status"] == "in_sync" for r in rows)}

    def heal(self):
        """Adopt the best valid chain. Rules (in order):
        1. a strictly longer valid chain always wins (several distinct longest chains with equal support -> conflict);
        2. at equal length, the chain held by a strict majority of reachable valid nodes wins;
        3. otherwise report a conflict - never guess. (With two nodes a disagreement can therefore never auto-resolve.)"""
        local_blocks = self.ledger.all_blocks()
        local = validate_blocks(local_blocks)
        peers = [r for r in self.survey() if r["status"] not in ("unreachable", "invalid_chain", "different_network")]
        heads = {}
        if local["valid"]:
            heads[local_blocks[-1]["hash"]] = {"blocks": local_blocks, "holders": 1}
        for r in peers:
            h = heads.setdefault(r["head"], {"blocks": r["blocks"], "holders": 0})
            h["holders"] += 1
        total = (1 if local["valid"] else 0) + len(peers)
        if not heads:
            return {"action": "none", "reason": "no valid chain available from any node"}
        longest = max(len(h["blocks"]) for h in heads.values())
        top = [(hd, h) for hd, h in heads.items() if len(h["blocks"]) == longest]
        mine_head = local_blocks[-1]["hash"] if local["valid"] else None
        if len(top) == 1:
            hd, chosen = top[0]
        else:   # several different chains of the same (longest) length
            maj = [(hd, h) for hd, h in top if h["holders"] * 2 > total]
            if not maj:
                return {"action": "conflict", "total_nodes": total, "chains": [{"head": hd, "holders": h["holders"]} for hd, h in top],
                        "reason": f"{len(top)} different valid chains of equal length and no strict majority - resolve manually"}
            hd, chosen = maj[0]
        if hd == mine_head:
            return {"action": "none", "reason": "local chain is already the best valid chain"}
        fork = self.ledger.replace_chain(chosen["blocks"])
        return {"action": "replaced", "from_block": fork, "new_height": len(chosen["blocks"]), "holders": chosen["holders"], "total_nodes": total,
                "reason": "local chain was invalid" if not local["valid"] else "adopted longer/majority valid chain"}

    def lookup_sha(self, sha):
        """Ask every reachable peer whether its own copy of the chain holds this hash (independent witnesses)."""
        wit = []
        for p in self.peers():
            st, d = self.call(p["url"], "GET", f"/api/node/lookup?sha={sha}")
            wit.append({"peer": p["url"], "name": p["name"], "reachable": st == 200, "found": bool(d.get("matches")) if st == 200 else None,
                        "block_index": d["matches"][0]["block_index"] if st == 200 and d.get("matches") else None})
        return wit
