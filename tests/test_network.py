import io, json, time
import pytest
from app.blockchain import build_block, node_id_of, validate_blocks
from conftest import make_network, make_pdf


def heads(net, names=("A", "B", "C")):
    return {n: net[n].info()["head_hash"] for n in names}


def doc(node, title="Deed", text=None):
    r = node.api.upload(node.admin, make_pdf(text or f"{title} agreement between the plaintiff and the defendant {time.time()}"), title=title)
    assert r.status_code == 201, r.json
    return r.json


def remine_from(node, k, mutate):
    """Attacker with the node's database AND signing key rewrites block k and re-mines every later block consistently."""
    from app.db import connect
    from app.blockchain import Ledger
    cfg = node.app.config
    L = Ledger(connect(cfg["JL"].DB_PATH), 1, cfg["SIGNER"], cfg["GENESIS"])
    blocks = L.all_blocks()
    new, prev = blocks[:k], blocks[k - 1]
    for b in blocks[k:]:
        txs = mutate(json.loads(json.dumps(b["txs"]))) if b["index"] == k else b["txs"]
        nb = build_block(b["index"], prev["hash"], txs, b["difficulty"], b["timestamp"], b["validator"], cfg["SIGNER"])
        new.append(nb); prev = nb
    assert validate_blocks(new)["valid"]               # the forgery is internally perfect
    L.replace_chain(new)


def test_blocks_replicate_to_all_peers(tmp_path):
    net = make_network(tmp_path)
    r = doc(net["A"])
    assert len(set(heads(net).values())) == 1 and net["B"].info()["height"] == net["A"].info()["height"] >= 2
    for n in "ABC":
        assert net[n].api.get(net[n].admin, "/api/chain/validate").json["valid"]
    sha = r["sha256"]
    for n in "BC":                                     # peers hold the hash independently of node A's database
        found = net[n].db.execute("SELECT idx FROM blocks WHERE txs LIKE ?", (f"%{sha}%",)).fetchone()
        assert found["idx"] == r["block_index"]
    a = net["A"].api.get(net["A"].admin, "/api/node/audit").json
    assert a["all_in_sync"] and {p["status"] for p in a["peers"]} == {"in_sync"}


def test_writes_from_any_validator_converge(tmp_path):
    net = make_network(tmp_path)
    doc(net["A"], "one"); doc(net["B"], "two"); doc(net["C"], "three")
    assert len(set(heads(net).values())) == 1
    assert net["A"].info()["height"] == 4


def test_late_node_catches_up_automatically(tmp_path):
    net = make_network(tmp_path)
    net["_offline"].add(net["C"].url)
    for i in range(3):
        doc(net["A"], f"d{i}")
    assert net["C"].info()["height"] == 1 and net["A"].info()["height"] == 4
    net["_offline"].clear()
    doc(net["A"], "after")                             # this broadcast makes C report 'behind' -> A pushes the missing blocks
    assert net["C"].info()["height"] == 5 and len(set(heads(net).values())) == 1
    assert net["C"].api.get(net["C"].admin, "/api/chain/validate").json["valid"]


def test_non_validator_node_is_read_only_and_unauthenticated_to_peers(tmp_path):
    net = make_network(tmp_path, names=("A", "B", "D"), validators=("A", "B"))
    r = net["D"].api.upload(net["D"].admin, make_pdf("hello. world of law."), title="x")
    assert r.status_code == 503 and "read-only" in r.json["error"]
    # D's signed requests are refused by validators
    st = net["D"].app.config["TRANSPORT"](net["A"].url, "GET", "/api/node/blocks?from=0", __import__("app.network", fromlist=["x"]).sign_headers(net["D"].app.config["SIGNER"], "GET", "/api/node/blocks?from=0"), None)
    assert st[0] == 401


def test_peer_endpoints_require_fresh_signed_request(tmp_path):
    net = make_network(tmp_path, names=("A", "B"))
    c = net["A"].api.c
    assert c.get("/api/node/blocks").status_code == 401
    from app.network import sign_headers
    sg = net["B"].app.config["SIGNER"]
    h = sign_headers(sg, "GET", "/api/node/blocks")
    assert c.get("/api/node/blocks", headers=h).status_code == 200
    assert c.get("/api/node/blocks", headers={**h, "X-Node-Ts": str(int(time.time()) - 3600)}).status_code == 401       # stale
    assert c.post("/api/node/blocks", headers=sign_headers(sg, "GET", "/api/node/blocks")).status_code in (401, 405)    # bound to the method


def test_captured_peer_request_cannot_be_replayed_or_have_its_body_swapped(tmp_path):
    """Security review #6: the signature used to cover only ts|method|path, so a body could be swapped and a request replayed."""
    from app.network import sign_headers
    net = make_network(tmp_path, names=("A", "B"))
    doc(net["A"])
    B = net["B"]; sg = net["A"].app.config["SIGNER"]
    last = B.db.execute("SELECT * FROM blocks ORDER BY idx DESC LIMIT 1").fetchone()
    blk = build_block(last["idx"] + 1, last["hash"], [{"type": "T", "ref": "r", "data": {"v": 1}, "actor": "a", "ts": 1}], 1, time.time(),
                      node_id_of(sg), sg)
    h = sign_headers(sg, "POST", "/api/node/receive", {"block": blk})
    other = {"block": {**blk, "txs": [{"type": "T", "ref": "r", "data": {"v": 999}, "actor": "a", "ts": 1}]}}
    assert B.api.c.post("/api/node/receive", headers=h, json=other).status_code == 401           # same signature, different body
    assert B.api.c.post("/api/node/receive", headers=h).status_code == 401                         # body dropped altogether
    first = B.api.c.post("/api/node/receive", headers=h, json={"block": blk})
    assert first.status_code == 200 and first.json["status"] == "accepted"
    assert B.api.c.post("/api/node/receive", headers=h, json={"block": blk}).status_code == 401   # exact replay
    nonce_less = {k: v for k, v in sign_headers(sg, "GET", "/api/node/blocks").items() if k != "X-Node-Nonce"}
    assert B.api.c.get("/api/node/blocks", headers=nonce_less).status_code == 401


def test_forged_or_unauthorised_blocks_are_rejected(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.network import sign_headers
    net = make_network(tmp_path, names=("A", "B"))
    doc(net["A"])
    B = net["B"]; head = B.app.test_client().get("/api/node/info").json
    last = B.db.execute("SELECT * FROM blocks ORDER BY idx DESC LIMIT 1").fetchone()
    hdrs = lambda body: sign_headers(net["A"].app.config["SIGNER"], "POST", "/api/node/receive", body)
    # (1) block signed by a rogue key that is not a validator
    rogue = Ed25519PrivateKey.generate()
    bad = build_block(last["idx"] + 1, last["hash"], [{"type": "DOC_VERSION", "ref": "X", "data": {"sha256": "0" * 64}, "actor": "evil", "ts": 1}], 1, time.time(), node_id_of(rogue), rogue)
    r = B.api.c.post("/api/node/receive", headers=hdrs({"block": bad}), json={"block": bad})
    assert r.json["status"] == "invalid" and "not an authorised validator" in r.json["detail"]
    # (2) correctly linked, signed by A, but contents altered after signing
    good = net["A"].app.test_client()  # build a legit block on A's key, then edit a tx
    legit = build_block(last["idx"] + 1, last["hash"], [{"type": "T", "ref": "r", "data": {"v": 1}, "actor": "a", "ts": 1}], 1, time.time(), node_id_of(net["A"].app.config["SIGNER"]), net["A"].app.config["SIGNER"])
    legit["txs"][0]["data"]["v"] = 2
    assert B.api.c.post("/api/node/receive", headers=hdrs({"block": legit}), json={"block": legit}).json["status"] == "invalid"
    # (3) wrong parent -> fork
    fork = build_block(last["idx"] + 1, "f" * 64, [{"type": "T", "ref": "r", "data": {}, "actor": "a", "ts": 1}], 1, time.time(), node_id_of(net["A"].app.config["SIGNER"]), net["A"].app.config["SIGNER"])
    assert B.api.c.post("/api/node/receive", headers=hdrs({"block": fork}), json={"block": fork}).json["status"] == "fork"
    assert B.api.get(B.admin, "/api/chain/validate").json["valid"]           # B's chain untouched by all three


def test_validator_added_on_chain_then_can_write_and_everyone_agrees(tmp_path):
    net = make_network(tmp_path, names=("A", "B", "D"), validators=("A", "B"), connect=False)
    for n, m in (("A", "B"), ("B", "A")):
        net[n].api.post(net[n].admin, "/api/node/peers", json={"url": net[m].url})
    # D is not yet a validator; admin of A adds it by transaction, then connects peers
    r = net["A"].api.post(net["A"].admin, "/api/node/validators", json={"node_id": net["_keys"]["D"], "name": "D"})
    assert r.status_code == 201
    assert net["A"].api.post(net["A"].admin, "/api/node/validators", json={"node_id": net["_keys"]["D"]}).status_code == 409
    assert net["A"].api.post(net["A"].admin, "/api/node/peers", json={"url": net["D"].url}).status_code == 201
    doc(net["A"], "pre-join")                          # broadcast -> D is 'behind' -> A pushes full history, including its own VALIDATOR_ADD
    assert net["D"].info()["height"] == net["A"].info()["height"] and net["D"].info()["is_validator"]
    net["D"].api.post(net["D"].admin, "/api/node/peers", json={"url": net["A"].url}); net["D"].api.post(net["D"].admin, "/api/node/peers", json={"url": net["B"].url})
    net["B"].api.post(net["B"].admin, "/api/node/peers", json={"url": net["D"].url})
    doc(net["D"], "from D")                            # D can now sign blocks and the others accept them
    assert heads(net, ("A", "B", "D")) == {k: net["A"].info()["head_hash"] for k in "ABD"}
    # removing D on-chain makes its blocks invalid again
    assert net["A"].api.post(net["A"].admin, "/api/node/validators/remove", json={"node_id": net["_keys"]["D"]}).status_code == 200
    assert not net["D"].app.test_client().get("/api/node/info").json["is_validator"]


def test_rewritten_history_is_detected_and_healed_by_majority(tmp_path):
    net = make_network(tmp_path)
    r = doc(net["A"], "Deed"); doc(net["A"], "Other")
    sha = r["sha256"]
    # attacker rewrites the hash of the deed in node A's chain and re-mines + re-signs everything after it
    def swap(txs):
        for t in txs:
            if t["type"] == "DOC_VERSION":
                t["data"]["sha256"] = "e" * 64
        return txs
    remine_from(net["A"], r["block_index"], swap)
    A = net["A"]
    assert A.api.get(A.admin, "/api/chain/validate").json["valid"] is True          # A's own check is fooled...
    aud = A.api.get(A.admin, "/api/node/audit").json
    assert not aud["all_in_sync"] and {p["status"] for p in aud["peers"]} == {"diverged"}
    assert all(p["first_divergence"] == r["block_index"] for p in aud["peers"])        # ...but peers pinpoint the first altered block
    # B and C still hold the original hash: independent witnesses
    wit = A.api.get(A.admin, "/api/verify/DOC-001?network=1").json              # peer lookups need a signed-in caller
    assert wit["authentic"] is False                                                   # A's rewritten ledger no longer matches the real file
    assert wit["network_confirmed"] is True and [w["found"] for w in wit["witnesses"]] == [True, True]   # B and C hold the genuine hash
    res = A.api.post(A.admin, "/api/node/heal").json                                   # 2 of 3 nodes agree -> strict majority
    assert res["action"] == "replaced" and res["from_block"] == r["block_index"] and res["holders"] == 2
    assert A.info()["head_hash"] == net["B"].info()["head_hash"] == net["C"].info()["head_hash"]
    assert A.db.execute("SELECT idx FROM blocks WHERE txs LIKE ?", (f"%{sha}%",)).fetchone()["idx"] == r["block_index"]
    assert net["B"].api.post(net["B"].admin, "/api/node/heal").json["action"] == "none"


def test_two_node_tie_is_reported_not_guessed(tmp_path):
    net = make_network(tmp_path, names=("A", "B"))
    r = doc(net["A"]); remine_from(net["A"], r["block_index"], lambda t: [dict(x, data=dict(x["data"], sha256="d" * 64)) if x["type"] == "DOC_VERSION" else x for x in t])
    res = net["A"].api.post(net["A"].admin, "/api/node/heal").json
    assert res["action"] == "conflict" and "no strict majority" in res["reason"]


def test_broken_local_chain_is_restored_from_peers(tmp_path):
    net = make_network(tmp_path)
    doc(net["A"]); doc(net["A"], "two")
    net["B"].db.execute("UPDATE blocks SET txs=replace(txs,'DOC_VERSION','DOC_VERSIoN') WHERE idx=1")    # crude tampering, no re-mining
    B = net["B"]
    assert B.api.get(B.admin, "/api/chain/validate").json["valid"] is False
    res = B.api.post(B.admin, "/api/node/heal").json
    assert res["action"] == "replaced" and "invalid" in res["reason"]
    assert B.api.get(B.admin, "/api/chain/validate").json["valid"] and B.info()["head_hash"] == net["A"].info()["head_hash"]


def test_peer_from_other_network_refused(tmp_path):
    a = make_network(tmp_path / "x", names=("A",), connect=False)
    b = make_network(tmp_path / "y", names=("A",), connect=False)
    a["A"].app.config["TRANSPORT"] = lambda url, m, p, h, body: (200, b["A"].api.c.get(p).json) if True else None
    r = a["A"].api.post(a["A"].admin, "/api/node/peers", json={"url": "http://other.test"})
    assert r.status_code == 409 and "different network" in r.json["error"]
