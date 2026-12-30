"""Server-side account recovery (run on the server, never over the network).

  python manage.py reset-user <username> [--data DIR]

Use this when the ONLY administrator has lost their password or authenticator app. It needs filesystem access to the database,
which is the proof of ownership: it sets a one-time temporary password (printed once), removes the authenticator so it is
re-enrolled at next sign-in, clears lockouts, signs every session out, forces a password change and writes an audit-log entry.
"""
import argparse, os, secrets, sys
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import audit
from app.db import connect, init_db


def reset_user(db_path, username):
    init_db(db_path)                                   # also applies any pending migrations
    db = connect(db_path)
    u = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
    if not u:
        return None
    temp = secrets.token_urlsafe(12) + "aA1"
    db.execute("BEGIN IMMEDIATE")
    db.execute("UPDATE users SET pw_hash=?, must_change=1, otp_enabled=0, otp_secret=NULL, otp_pending=NULL, otp_last_step=0, "
               "failed_logins=0, locked_until=0, active=1, tver=tver+1 WHERE id=?", (generate_password_hash(temp), u["id"]))
    db.execute("DELETE FROM login_guard WHERE user_id=?", (u["id"],))
    audit.log(db, None, "USER_RESET", f"{u['username']} reset from the server console", username="console")
    db.execute("COMMIT")
    return temp


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["reset-user"])
    ap.add_argument("username")
    ap.add_argument("--data", default=os.environ.get("JL_DATA_DIR", str(Path(__file__).parent / "data")))
    a = ap.parse_args(argv)
    temp = reset_user(Path(a.data) / "justice_ledger.db", a.username)
    if temp is None:
        print("no such user", file=sys.stderr)
        return 1
    print(f"Temporary password for {a.username}: {temp}\nIt works once for sign-in; you will be asked to set a new password and re-enrol the authenticator.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
