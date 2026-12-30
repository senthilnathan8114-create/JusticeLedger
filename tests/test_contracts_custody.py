import pytest
from app import contracts, audit, get_ledger
from conftest import make_pdf, add_org


def setup_doc(api):
    add_org(api); api.upload("advocate", make_pdf())


def deploy(api, **params):
    return api.post("admin1", "/api/contracts", json={"name": "SHARE_POLICY", "params": params})


def test_deploy_is_admin_only_validated_and_on_chain(api):
    assert api.post("advocate", "/api/contracts", json={"name": "SHARE_POLICY", "params": {}}).status_code == 403
    assert deploy(api, allowed_orgs=["bogus"]).status_code == 400
    assert deploy(api, required_approvals=0).status_code == 400
    assert deploy(api, consent_ttl_days="7").status_code == 400
    r = deploy(api, allowed_orgs=["court", "police"], auto_approve=True, consent_ttl_days=30)
    assert r.status_code == 201
    blk = api.get("admin1", f"/api/chain/block/{r.json['contract_block']}").json["txs"][0]
    assert blk["type"] == "CONTRACT_DEPLOY" and blk["data"]["code_hash"] == contracts.code_hash("SHARE_POLICY") and blk["data"]["params"]["consent_ttl_days"] == 30
    c = api.get("advocate", "/api/contracts").json[0]
    assert c["code_matches_deployment"] and c["deployed"]["params"]["allowed_orgs"] == ["court", "police"]


def test_contract_auto_approves_when_all_conditions_hold(api):
    setup_doc(api); deploy(api, auto_approve=True)
    r = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    assert r["status"] == "consent_required" and r["contract"]["reason"] == "consent_required"        # no consent yet -> denied by contract
    api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"})
    r = api.post("court1", "/api/share/requests", json={"doc_id": 1, "reason": "hearing"}).json
    assert r["status"] == "approved" and r["contract"]["decision"] == "approve"                       # no human administrator involved
    assert api.get("court1", "/api/documents/1/download").status_code == 200
    ex = api.get("admin1", "/api/contracts/executions").json
    assert ex["all_replays_match"] and [e["decision"] for e in ex["executions"]] == ["deny", "approve"]
    dec = [t for b in api.get("admin1", "/api/chain?limit=50").json["blocks"] for t in b["txs"] if t["type"] == "SHARE_DECISION"][0]
    assert dec["actor"] == "contract:SHARE_POLICY" and dec["data"]["exec_block"] == ex["executions"][-1]["block_index"]


def test_policy_denies_unlisted_org_unverified_and_rate_limited(api):
    setup_doc(api); deploy(api, allowed_orgs=["police"], auto_approve=True)
    api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"})
    r = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    assert r["status"] == "rejected" and "not permitted" in r["contract"]["reason"]
    deploy(api, allowed_orgs=["court"], auto_approve=True, max_requests_per_day=2)      # the rejected request above already counts as 1 today
    assert api.post("court1", "/api/share/requests", json={"doc_id": 1}).json["status"] == "approved"
    assert "limit" in api.post("court1", "/api/share/requests", json={"doc_id": 1}).json["contract"]["reason"]


def test_consent_expiry_read_from_chain(api, monkeypatch):
    setup_doc(api); deploy(api, auto_approve=True, consent_ttl_days=7)
    con = api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"}).json
    assert con["expires_at"]
    assert api.post("court1", "/api/share/requests", json={"doc_id": 1}).json["status"] == "approved"
    monkeypatch.setattr(audit, "now_iso", lambda: "2099-01-01T00:00:00+00:00")                       # 70 years later
    assert api.get("court1", "/api/documents/1/download").status_code == 404                         # access lapsed automatically
    r = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    assert r["status"] == "consent_required"
    # editing the DB expiry cannot extend it: the chain transaction is authoritative
    from app.db import connect
    connect(api.c.application.config["JL"].DB_PATH).execute("UPDATE consents SET expires_at=NULL")
    assert api.get("court1", "/api/documents/1/download").status_code == 404


def test_multi_admin_approval_counted_on_chain(api):
    setup_doc(api)
    api.post("admin1", "/api/users", json={"username": "admin2", "full_name": "Second Admin", "role": "admin", "password": "Passw0rdX"}); api.login("admin2")
    deploy(api, required_approvals=2)
    api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"})
    sr = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    assert sr["status"] == "pending" and sr["contract"]["decision"] == "review"
    d1 = api.post("admin1", f"/api/share/requests/{sr['id']}/decide", json={}).json
    assert d1 == {"status": "pending", "approvals": 1, "required": 2}
    assert api.post("admin1", f"/api/share/requests/{sr['id']}/decide", json={}).status_code == 409   # same admin cannot approve twice
    assert api.get("court1", "/api/documents/1/download").status_code == 404                          # one approval is not enough
    assert api.post("admin2", f"/api/share/requests/{sr['id']}/decide", json={}).json["status"] == "approved"
    assert api.get("court1", "/api/documents/1/download").status_code == 200
    types = [t["type"] for b in api.get("admin1", "/api/chain?limit=50").json["blocks"] for t in b["txs"]]
    assert types.count("SHARE_APPROVAL") == 2


def test_replay_detects_a_falsified_execution(api):
    setup_doc(api); deploy(api, auto_approve=True)
    api.post("court1", "/api/share/requests", json={"doc_id": 1})                                   # honest execution (deny)
    app = api.c.application
    with app.app_context():                                                                         # a dishonest node writes a fake 'approve'
        led = get_ledger(); dep = contracts.active(led, "SHARE_POLICY")
        led.record("CONTRACT_EXEC", "SHARE_POLICY", {"contract_block": dep["block_index"], "code_hash": dep["code_hash"],
                   "inputs": {"doc_status": "Verified", "org_role": "court", "has_consent": False, "consent_expires_at": None, "now": "x", "requests_today": 0},
                   "result": {"decision": "approve", "reason": "all policy conditions satisfied"}}, actor="evil")
    ex = api.get("admin1", "/api/contracts/executions").json
    assert ex["all_replays_match"] is False and "different result" in ex["executions"][-1]["problem"]


def test_changed_contract_source_is_refused(api, monkeypatch):
    setup_doc(api); deploy(api, auto_approve=True)
    monkeypatch.setattr(contracts, "code_hash", lambda name: "0" * 64)                              # simulate someone editing the source
    r = api.post("court1", "/api/share/requests", json={"doc_id": 1})
    assert r.status_code == 503 and "code hash mismatch" in r.json["error"]
    assert api.get("advocate", "/api/contracts").json[0]["code_matches_deployment"] is False


# ------------------------------------------------------------------ chain of custody
def test_custody_chain(api):
    api.post("advocate", "/api/evidence", json={"name": "Knife (catalogue)", "key": "abcd1234"})
    h = api.get("advocate", "/api/evidence/1/custody").json
    assert h["current_custodian"] == "advocate" and h["continuous"] and h["history"][0]["action"] == "collected"
    assert api.post("admin1", "/api/evidence/1/custody", json={"to_username": "nobody"}).status_code == 400
    api.reg("clerk2", "Clerk"); api.post("admin1", "/api/users/3", json={}, headers=None) if False else None
    assert api.post("advocate", "/api/evidence/1/custody", json={"to_username": "advocate"}).status_code == 409   # already holder
    add_org(api); assert api.post("advocate", "/api/evidence/1/custody", json={"to_username": "court1"}).status_code == 400   # no evidence access
    r = api.post("advocate", "/api/evidence/1/custody", json={"to_username": "clerk2", "note": "to forensics lab"})
    assert r.status_code == 201
    assert api.post("advocate", "/api/evidence/1/custody", json={"to_username": "admin1"}).status_code == 403         # no longer the custodian
    assert api.post("clerk2", "/api/evidence/1/custody", json={"to_username": "admin1", "note": "returned"}).status_code == 201
    h = api.get("admin1", "/api/evidence/1/custody").json
    assert [(x["from"], x["to"]) for x in h["history"]] == [(None, "advocate"), ("advocate", "clerk2"), ("clerk2", "admin1")] and h["continuous"]
    assert h["history"][1]["note"] == "to forensics lab" and all(x["block_index"] for x in h["history"])
    assert api.get("admin1", "/api/chain/validate").json["valid"]


def test_revoked_consent_ends_access_even_if_db_row_is_forced_active(api):
    setup_doc(api)
    con = api.post("advocate", "/api/documents/1/consents", json={"org_role": "court"}).json
    sr = api.post("court1", "/api/share/requests", json={"doc_id": 1}).json
    api.post("admin1", f"/api/share/requests/{sr['id']}/decide", json={})
    assert api.get("court1", "/api/documents/1/download").status_code == 200
    api.delete("advocate", f"/api/consents/{con['id']}")
    from app.db import connect
    connect(api.c.application.config["JL"].DB_PATH).execute("UPDATE consents SET status='active', revoked_at=NULL")   # attacker un-revokes in the DB
    assert api.get("court1", "/api/documents/1/download").status_code == 404                                           # the chain still says revoked


def test_share_row_planted_directly_in_db_grants_nothing(api):
    setup_doc(api)
    from app.db import connect
    db = connect(api.c.application.config["JL"].DB_PATH)
    db.execute("INSERT INTO consents(doc_id,grantor_id,org_role,block_index,created_at) VALUES(1,2,'court',0,'x')")
    db.execute("INSERT INTO share_requests(doc_id,requester_id,org_role,status,consent_id,created_at) VALUES(1,3,'court','approved',1,'x')")
    assert api.get("court1", "/api/documents/1/download").status_code == 404
    assert api.get("court1", "/api/documents").json == []
