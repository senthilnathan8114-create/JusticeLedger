"""Offline key-management tool (run on the server, never over the network).

  python keytool.py status  [--data DIR]
  python keytool.py split   --shares 5 --threshold 3 [--data DIR]      # print Shamir shares of the current master key
  python keytool.py recover --share S1 --share S2 --share S3 --data NEWDIR [--commitment HEX]
                                                                       # rebuild the master key into NEWDIR/keys
Hand each share to a different official; any <threshold> of them can restore the key, fewer reveal nothing.
After `recover`, copy your database and vault/ next to NEWDIR/keys and start the app with JL_DATA_DIR=NEWDIR.
"""
import argparse, os, sys
from pathlib import Path
from app.keys import KeyRing, split_secret, recover_secret


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["status", "split", "recover"])
    ap.add_argument("--data", default=os.environ.get("JL_DATA_DIR", str(Path(__file__).parent / "data")))
    ap.add_argument("--shares", type=int, default=5)
    ap.add_argument("--threshold", type=int, default=3)
    ap.add_argument("--share", action="append", default=[])
    ap.add_argument("--commitment", help="expected key commitment (from /api/keys/status) to verify the recovery")
    a = ap.parse_args()
    keys = Path(a.data) / "keys"
    if a.cmd == "status":
        kr = KeyRing(keys, create=False)
        print("current key version:", kr.current_id, "| versions present:", kr.key_ids(), "| commitment:", kr.commitment())
    elif a.cmd == "split":
        kr = KeyRing(keys, create=False)
        kid, key = kr.current()
        print(f"Key version {kid}, commitment {kr.commitment()}\nGive each line below to a DIFFERENT custodian ({a.threshold} of {a.shares} restore the key):")
        for s in split_secret(key, a.shares, a.threshold, kid):
            print(" ", s)
    else:
        kid, key = recover_secret(a.share)
        if a.commitment and KeyRing.commitment_of(key) != a.commitment:
            sys.exit("Recovered key does NOT match the expected commitment - wrong or corrupted shares. Nothing written.")
        kr = KeyRing(keys, create=False)
        kr.install(kid, key)
        print(f"Recovered master key version {kid} into {keys} (commitment {kr.commitment(kid)})")


if __name__ == "__main__":
    main()
