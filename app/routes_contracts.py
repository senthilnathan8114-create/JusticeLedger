from flask import Blueprint, g
from . import audit, get_ledger, contracts
from .auth import login_required
from .db import get_db
from .util import ok, err, body

bp = Blueprint("contracts", __name__)


@bp.get("/contracts")
@login_required()
def list_contracts():
    led = get_ledger()
    out = []
    for name, reg in contracts.REGISTRY.items():
        dep = contracts.active(led, name)
        out.append({"name": name, "version": reg["version"], "source_hash_now": contracts.code_hash(name), "deployed": dep,
                    "code_matches_deployment": bool(dep) and dep["code_hash"] == contracts.code_hash(name),
                    "history": [{"block": d["block_index"], "params": d["tx"]["data"]["params"], "by": d["tx"]["actor"]} for d in led.find_all("CONTRACT_DEPLOY", name)]})
    return ok(out)


@bp.post("/contracts")
@login_required("contracts.manage")
def deploy():
    b = body()
    try:
        res = contracts.deploy(get_ledger(), b.get("name", "SHARE_POLICY"), b.get("params"), g.user["username"])
    except contracts.ContractError as e:
        return err(str(e))
    audit.log(get_db(), g.user, "CONTRACT_DEPLOYED", f"{b.get('name', 'SHARE_POLICY')} block={res['contract_block']}")
    return ok(res, 201)


@bp.get("/contracts/executions")
@login_required()
def executions():
    rows = contracts.replay(get_ledger())
    return ok({"executions": rows, "all_replays_match": all(r["replay_ok"] for r in rows)})
