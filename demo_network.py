"""Viva demo: a 3-node consortium (court / registry / legal-service). Shows replication, a rewritten-history attack that
passes the attacked node's OWN integrity check, detection by peers, and majority healing.
Runs entirely in-process in a temp directory. Needs the dev extras (reportlab):  python demo_network.py"""
import json, pathlib, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tests"))
from conftest import make_network, make_pdf          # same harness the test-suite uses (in-process transport)
from app.blockchain import Ledger, build_block
from app.db import connect


def step(t): print("\n" + t)
def show(ok, msg): print(("  [ OK ] " if ok else "  [!!!!] ") + msg)


def main():
    net = make_network(pathlib.Path(tempfile.mkdtemp()), names=("Court", "Registry", "LegalService"))
    C, R, L = net["Court"], net["Registry"], net["LegalService"]
    step("1. Court uploads a deed; the block is signed by Court's validator key and broadcast to the peers")
    r = C.api.upload(C.admin, make_pdf("Sale deed: Plot 42 sold for Rs 50,00,000 to the purchaser. The vendor shall deliver title."), title="Sale Deed").json
    heads = {n.name: n.info()["head_hash"][:12] for n in (C, R, L)}
    show(len(set(heads.values())) == 1, f"all three nodes hold block #{r['block_index']}: {heads}")

    step("2. Attack: an insider with Court's database AND signing key rewrites the deed's hash and re-mines every later block")
    cfg = C.app.config
    led = Ledger(connect(cfg["JL"].DB_PATH), 1, cfg["SIGNER"], cfg["GENESIS"])
    blocks, k = led.all_blocks(), r["block_index"]
    new, prev = blocks[:k], blocks[k - 1]
    for b in blocks[k:]:
        txs = json.loads(json.dumps(b["txs"]))
        for t in txs:
            if t["type"] == "DOC_VERSION":
                t["data"]["sha256"] = "e" * 64
        nb = build_block(b["index"], prev["hash"], txs, b["difficulty"], b["timestamp"], b["validator"], cfg["SIGNER"])
        new.append(nb); prev = nb
    led.replace_chain(new)
    show(C.api.get(C.admin, "/api/chain/validate").json["valid"], "Court's OWN validation passes (hashes, PoW and signatures are all internally consistent) - the forgery is perfect locally")

    step("3. Detection: peers hold an independent copy")
    aud = C.api.get(C.admin, "/api/node/audit").json
    show(not aud["all_in_sync"], "audit: " + ", ".join(f"{p['name']}={p['status']} (first divergence block #{p.get('first_divergence')})" for p in aud["peers"]))
    w = C.api.get(C.admin, "/api/verify/DOC-001?network=1").json     # peer look-ups need a signed-in caller
    show(w["network_confirmed"], f"public verify: local ledger authentic={w['authentic']}, but {sum(x['found'] for x in w['witnesses'])} of {len(w['witnesses'])} peers hold the genuine hash")

    step("4. Healing: 2 of 3 nodes agree -> strict majority overwrites the forged chain")
    h = C.api.post(C.admin, "/api/node/heal").json
    show(h["action"] == "replaced", f"{h['action']} from block #{h.get('from_block')} ({h.get('holders')} holders)")
    same = len({n.info()["head_hash"] for n in (C, R, L)}) == 1
    show(same, "all three heads identical again; DOC-001 verifies: " + str(C.api.get(C.admin, "/api/verify/DOC-001").json["authentic"]))
    print("\nLimit (stated honestly): proof-of-authority - if a MAJORITY of validators collude, history can be rewritten. This is not Byzantine-fault-tolerant.")


if __name__ == "__main__":
    main()
