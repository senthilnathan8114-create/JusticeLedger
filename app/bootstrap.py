"""Safe creation of the FIRST administrator.

On a brand-new database whoever registers first becomes the administrator. If the server is reachable from a network that
is a race an attacker could win. So the first account may only be created (a) from the server machine itself (a direct
loopback connection with no proxy headers), or (b) by presenting the one-time bootstrap code that the server writes to
data/bootstrap.code (owner-only) and prints to its log at first start. The code is deleted once an administrator exists."""
import hmac, logging, secrets
from flask import request
from .config import write_private

LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
log = logging.getLogger("justice_ledger")


def is_local_request():
    """A direct connection from this machine. Anything that went through a proxy (X-Forwarded-For etc.) is NOT local, because
    behind a same-host reverse proxy every remote visitor appears to come from 127.0.0.1."""
    return request.remote_addr in LOOPBACK and not any(h in request.headers for h in ("X-Forwarded-For", "Forwarded", "X-Real-IP"))


def _path(cfg):
    return cfg.DATA_DIR / "bootstrap.code"


def ensure_code(cfg):
    p = _path(cfg)
    if not p.exists():
        write_private(p, secrets.token_urlsafe(18).encode())
        log.warning("FIRST RUN: no administrator exists yet. Create the first account from this machine (http://localhost), or "
                    "supply this one-time bootstrap code when registering: %s   (also in %s)", p.read_text(), p)


def check(cfg, supplied):
    p = _path(cfg)
    return bool(supplied) and p.exists() and hmac.compare_digest(str(supplied).encode(), p.read_bytes().strip())


def retire(cfg):
    try:
        _path(cfg).unlink()
    except FileNotFoundError:
        pass
