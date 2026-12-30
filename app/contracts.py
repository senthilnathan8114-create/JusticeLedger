"""Smart-contract engine: deterministic policy programs whose code hash and parameters live ON the blockchain.

This is a purpose-built rules engine, not an EVM. A contract is a pure Python function (params, ctx) -> result.
  deploy   -> CONTRACT_DEPLOY tx  {name, version, code_hash = SHA-256(source), params}
  execute  -> CONTRACT_EXEC tx    {contract_block, code_hash, inputs, result}
  replay   -> anyone re-runs the function on the recorded inputs + deployed params and compares with the recorded
              result. If the source file was edited after deployment the hash differs and execution is refused.
Because the function is pure (no clock, no randomness, no I/O - time is passed in `ctx`) results are reproducible.
"""
import inspect
from .blockchain import sha256_hex

REGISTRY = {}


def contract(name, version=1):
    def deco(fn):
        REGISTRY[name] = {"fn": fn, "version": version}
        return fn
    return deco


def code_hash(name) -> str:
    return sha256_hex(inspect.getsource(REGISTRY[name]["fn"]).encode())


class ContractError(Exception):
    pass


@contract("SHARE_POLICY", 1)
def share_policy(params, ctx):
    # ctx: doc_status, org_role, has_consent, consent_expires_at, now, requests_today   (all ISO-8601 UTC strings / plain values)
    if ctx["doc_status"] != "Verified":
        return {"decision": "deny", "reason": "document is not in Verified status"}
    if ctx["org_role"] not in params.get("allowed_orgs", []):
        return {"decision": "deny", "reason": "organisation type not permitted by policy"}
    if not ctx["has_consent"]:
        return {"decision": "deny", "reason": "consent_required"}
    if ctx["consent_expires_at"] and ctx["now"] > ctx["consent_expires_at"]:
        return {"decision": "deny", "reason": "consent has expired"}
    if ctx["requests_today"] >= params.get("max_requests_per_day", 50):
        return {"decision": "deny", "reason": "daily request limit reached"}
    if params.get("auto_approve") and params.get("required_approvals", 1) <= 1:
        return {"decision": "approve", "reason": "all policy conditions satisfied"}
    return {"decision": "review", "reason": f"conditions satisfied; needs {params.get('required_approvals', 1)} administrator approval(s)"}


def validate_params(name, p):
    if name == "SHARE_POLICY":
        from .config import ORG_ROLES
        allowed = p.get("allowed_orgs", sorted(ORG_ROLES))
        if not isinstance(allowed, list) or not set(allowed) <= ORG_ROLES:
            raise ContractError(f"allowed_orgs must be a subset of {sorted(ORG_ROLES)}")
        out = {"allowed_orgs": sorted(allowed), "auto_approve": bool(p.get("auto_approve", False))}
        for k, lo, hi, dflt in (("required_approvals", 1, 5, 1), ("consent_ttl_days", 0, 3650, 0), ("max_requests_per_day", 1, 10000, 50)):
            v = p.get(k, dflt)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ContractError(f"{k} must be an integer between {lo} and {hi}")
            out[k] = v
        return out
    raise ContractError("unknown contract")


def active(ledger, name):
    """Latest deployment of `name` on the chain, or None."""
    deps = ledger.find_all("CONTRACT_DEPLOY", name)
    return {"block_index": deps[-1]["block_index"], **deps[-1]["tx"]["data"]} if deps else None


def deploy(ledger, name, params, actor):
    if name not in REGISTRY:
        raise ContractError("unknown contract")
    clean = validate_params(name, params or {})
    rec = ledger.record("CONTRACT_DEPLOY", name, {"name": name, "version": REGISTRY[name]["version"], "code_hash": code_hash(name), "params": clean}, actor=actor)
    return {"contract_block": rec["block_index"], "code_hash": code_hash(name), "params": clean}


def execute(ledger, name, ctx, actor):
    dep = active(ledger, name)
    if not dep:
        return None
    if dep["code_hash"] != code_hash(name):
        raise ContractError("contract source changed since deployment (code hash mismatch) - execution refused")
    result = REGISTRY[name]["fn"](dep["params"], ctx)
    rec = ledger.record("CONTRACT_EXEC", name, {"contract_block": dep["block_index"], "code_hash": dep["code_hash"], "inputs": ctx, "result": result}, actor=actor)
    return {**result, "exec_block": rec["block_index"], "contract_block": dep["block_index"], "params": dep["params"]}


def replay(ledger, limit=200):
    """Independently re-run recorded executions. Returns per-execution verdicts."""
    out = []
    for name in REGISTRY:
        for e in ledger.find_all("CONTRACT_EXEC", name)[-limit:]:
            d = e["tx"]["data"]
            dep_tx = ledger.find_tx(d["contract_block"], "CONTRACT_DEPLOY", name)
            row = {"block_index": e["block_index"], "contract": name, "decision": d["result"]["decision"], "reason": d["result"]["reason"], "replay_ok": False}
            if not dep_tx:
                row["problem"] = "deployment transaction not found"
            elif dep_tx["data"]["code_hash"] != d["code_hash"]:
                row["problem"] = "execution used different code than the deployment"
            elif d["code_hash"] != code_hash(name):
                row["problem"] = "contract source has changed since this execution"
            else:
                again = REGISTRY[name]["fn"](dep_tx["data"]["params"], d["inputs"])
                row["replay_ok"] = again == d["result"]
                if not row["replay_ok"]:
                    row["problem"] = f"replay produced a different result: {again}"
            out.append(row)
    return sorted(out, key=lambda r: r["block_index"])
