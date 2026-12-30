"""Verify a Justice Ledger proof package OFFLINE (no server, no network).

  python verify_package.py proof.json|disclosure.json [--file deed.pdf] [--genesis genesis.json] [--trust NODE_ID ...]

Exit code 0 = every check passed. Give --genesis (the consortium's genesis.json) so the validator identity is
checked against a list YOU trust; without it the result carries a warning.
"""
import argparse, json, os, sys, types

# Standalone: load only the pure verification modules, NOT the Flask server (app/__init__.py is never executed).
# A verifier therefore needs nothing but Python and the `cryptography` package.
_pkg = types.ModuleType("app")
_pkg.__path__ = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "app")]
sys.modules["app"] = _pkg
from app.proof import verify_package, verify_disclosure_package, trusted_from_genesis


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("package"); ap.add_argument("--file"); ap.add_argument("--genesis"); ap.add_argument("--trust", action="append", default=[])
    a = ap.parse_args()
    pkg = json.load(open(a.package))
    trusted = None
    if a.genesis or a.trust:
        trusted = list(a.trust) + (trusted_from_genesis(json.load(open(a.genesis))) if a.genesis else [])
    if pkg.get("format") == "jl-disclosure-v1":
        res = verify_disclosure_package(pkg, trusted)
        for r in pkg["revealed"]:
            print(f"  revealed line {r['index']}: {r['text']}")
    else:
        res = verify_package(pkg, open(a.file, "rb").read() if a.file else None, trusted)
    for c in res["checks"]:
        print(("  [ OK ] " if c["ok"] else "  [FAIL] ") + c["check"] + (f"  ({c['detail']})" if c["detail"] else ""))
    print("\nRESULT:", "VALID" if res["valid"] else "INVALID", "|", res["trust_note"])
    sys.exit(0 if res["valid"] else 1)


if __name__ == "__main__":
    main()
