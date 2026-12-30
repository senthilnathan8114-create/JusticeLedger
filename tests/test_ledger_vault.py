import json, os, pytest
from app.blockchain import Ledger, sha256_hex, merkle_root
from app.db import connect, init_db
from app.storage import Vault, IntegrityError
from app.keys import KeyRing


@pytest.fixture()
def ledger(tmp_path):
    init_db(tmp_path / "t.db")
    return Ledger(connect(tmp_path / "t.db"), difficulty=2)


def test_sha256_known_vector():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_chain_links_and_pow(ledger):
    for i in range(5):
        ledger.record("T", f"r{i}", {"i": i})
    v = ledger.validate()
    assert v["valid"] and v["height"] == 6
    b = ledger.get(3)
    assert b["hash"].startswith("00") and b["prev_hash"] == ledger.get(2)["hash"]


def test_merkle_multi_tx(ledger):
    b = ledger.append([{"type": "T", "ref": str(i), "data": {}, "actor": "x"} for i in range(3)])
    assert b["merkle_root"] == merkle_root(b["txs"]) and ledger.validate()["valid"]


def test_tampering_transaction_detected(ledger):
    ledger.record("DOC", "d1", {"sha256": "a" * 64}); ledger.record("DOC", "d2", {"sha256": "b" * 64})
    row = ledger.db.execute("SELECT txs FROM blocks WHERE idx=1").fetchone()
    ledger.db.execute("UPDATE blocks SET txs=? WHERE idx=1", (row["txs"].replace("a" * 64, "c" * 64),))
    v = ledger.validate()
    assert not v["valid"] and any(e["block"] == 1 and "merkle" in e["error"] for e in v["errors"])


def test_rewriting_block_breaks_following_link(ledger):
    ledger.record("DOC", "d1", {}); ledger.record("DOC", "d2", {})
    ledger.db.execute("UPDATE blocks SET nonce=nonce+1 WHERE idx=1")
    errs = ledger.validate()["errors"]
    assert any(e["block"] == 1 for e in errs)


def test_deleted_block_detected(ledger):
    for i in range(3):
        ledger.record("T", str(i), {})
    ledger.db.execute("DELETE FROM blocks WHERE idx=2")
    assert not ledger.validate()["valid"]


def test_vault_roundtrip_and_tamper(tmp_path):
    v = Vault(tmp_path / "v", KeyRing(tmp_path / "keys"))
    cid = v.put(b"secret legal bytes")
    assert v.get(cid) == b"secret legal bytes"
    raw = (tmp_path / "v" / cid).read_bytes()
    assert b"secret legal bytes" not in raw          # encrypted at rest
    (tmp_path / "v" / cid).write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(IntegrityError):
        v.get(cid)
