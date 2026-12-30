"""Brute-force protection that cannot be turned into a way to lock somebody else out.

The first version kept ONE counter per account: five wrong passwords from anywhere locked the real owner out (a denial of service
needing nothing but a username). Now:

  * every (account, client address) pair has its own counter and lock. An attacker burns only their own address's attempts;
  * all failures also add to an account-wide counter. Crossing a higher threshold (ACCOUNT_FACTOR x the per-pair limit, i.e.
    many failures from many addresses = a distributed guessing attack) locks the account for people signing in from an
    address that has NOT signed in successfully in the last KNOWN_DAYS. The owner's usual address keeps working;
  * a successful sign-in clears the pair counter and records the address as known.

Limits that remain: an attacker who controls enough addresses can still stop the owner signing in from a NEW address for
`login_lock_seconds` at a time. Making that impossible would mean making guessing possible. All state is in SQLite so it
survives restarts and is shared by every worker."""
import time
from .db import get_setting
from .hardening import client_ip

ACCOUNT_FACTOR = 5
KNOWN_DAYS = 30


def _row(db, uid, ip):
    return db.execute("SELECT * FROM login_guard WHERE user_id=? AND ip=?", (uid, ip)).fetchone()


def retry_after(db, u):
    """Seconds until this attempt may be made, or 0 if it may proceed."""
    now, ip = time.time(), client_ip()
    r = _row(db, u["id"], ip)
    if r and r["locked_until"] > now:
        return int(r["locked_until"] - now) + 1
    if u["locked_until"] > now:                                # account-wide lock (distributed attack in progress)
        known = r is not None and r["last_ok"] and now - r["last_ok"] < KNOWN_DAYS * 86400
        if not known:
            return int(u["locked_until"] - now) + 1
    return 0


def fail(db, u):
    now, ip = time.time(), client_ip()
    limit, secs = get_setting(db, "login_max_attempts"), get_setting(db, "login_lock_seconds")
    r = _row(db, u["id"], ip)
    n = (r["fails"] if r else 0) + 1
    lock = now + secs if n >= limit else 0
    db.execute("INSERT INTO login_guard(user_id,ip,fails,locked_until,last_ok,updated) VALUES(?,?,?,?,?,?) "
               "ON CONFLICT(user_id,ip) DO UPDATE SET fails=excluded.fails, locked_until=excluded.locked_until, updated=excluded.updated",
               (u["id"], ip, 0 if lock else n, lock, r["last_ok"] if r else 0, now))
    total = u["failed_logins"] + 1
    acct_lock = now + secs if total >= limit * ACCOUNT_FACTOR else 0
    db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (0 if acct_lock else total, acct_lock or u["locked_until"], u["id"]))
    if len(ip) and now % 50 < 1:                               # cheap housekeeping: forget stale, unlocked, never-successful rows
        db.execute("DELETE FROM login_guard WHERE updated<? AND locked_until<? AND last_ok=0", (now - 86400, now))


def succeed(db, u):
    now, ip = time.time(), client_ip()
    db.execute("INSERT INTO login_guard(user_id,ip,fails,locked_until,last_ok,updated) VALUES(?,?,?,?,?,?) "
               "ON CONFLICT(user_id,ip) DO UPDATE SET fails=0, locked_until=0, last_ok=excluded.last_ok, updated=excluded.updated",
               (u["id"], ip, 0, 0, now, now))
    db.execute("UPDATE users SET failed_logins=0 WHERE id=?", (u["id"],))
