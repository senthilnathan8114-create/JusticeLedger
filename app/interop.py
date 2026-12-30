"""Interoperability: API keys for external systems (e-filing, case-management) and signed outbound webhooks.

API keys   - "jlk_..." secrets, stored only as SHA-256; bound to a service account with the least-privilege `efiling` role.
Webhooks   - events are POSTed as JSON with  X-JL-Signature: sha256=HMAC-SHA256(secret, timestamp + "." + body)
             and X-JL-Timestamp, so the receiver can authenticate the sender and reject replays.
Payloads carry identifiers and hashes only - never document content or personal data."""
import hashlib, hmac, ipaddress, json, secrets, socket, time, urllib.parse, urllib.request
from flask import current_app
from .blockchain import sha256_hex

EVENTS = {"document.registered", "document.rejected", "case.created", "share.decided", "tamper.detected"}


def new_api_key() -> str:
    return "jlk_" + secrets.token_urlsafe(32)


def key_hash(key: str) -> str:
    return sha256_hex(key.encode())


def safe_url(url: str):
    """Reject URLs that could be abused to reach cloud-metadata / link-local services (SSRF). Private ranges stay allowed
    because courts and police run on private networks."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        return "url must be http(s) without credentials"
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80)):
            ip = ipaddress.ip_address(sa[0])
            if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                return "url resolves to a link-local/unspecified address"
    except socket.gaierror:
        return "host does not resolve"
    return None


def sign_body(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, ts: str, body: bytes, header: str, max_age=300) -> bool:
    """For webhook RECEIVERS: authenticate a delivery and reject replays older than `max_age` seconds."""
    return ts.isdigit() and abs(time.time() - int(ts)) <= max_age and hmac.compare_digest(sign_body(secret, ts, body), header or "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A receiver must not be able to bounce us to another host (e.g. a metadata service or a file:// URL)."""
    def redirect_request(self, *a, **kw):
        return None


NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)


def http_post(url, headers, body, timeout=5):
    bad = safe_url(url)                      # re-resolve at send time: narrows the DNS-rebinding window
    if bad:
        raise ValueError(bad)
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    with NO_REDIRECT_OPENER.open(req, timeout=timeout) as r:     # nosec B310 - scheme/host vetted by safe_url above
        return r.status


def notify(event: str, data: dict):
    """Best-effort fan-out to subscribed webhooks. Never raises: a dead receiver must not break a court filing."""
    from . import audit
    from .db import get_db
    db, ring = get_db(), current_app.config["KEYRING"]
    post = current_app.config.get("WEBHOOK_TRANSPORT") or http_post
    for h in db.execute("SELECT * FROM webhooks WHERE active=1").fetchall():
        if event not in json.loads(h["events"]):
            continue
        body = json.dumps({"event": event, "id": secrets.token_hex(8), "created": audit.now_iso(), "data": data}, sort_keys=True).encode()
        ts = str(int(time.time()))
        try:
            sec = ring.unseal(bytes(h["secret_enc"])).decode()
            post(h["url"], {"Content-Type": "application/json", "X-JL-Event": event, "X-JL-Timestamp": ts, "X-JL-Signature": sign_body(sec, ts, body)}, body)
        except Exception as e:
            audit.log(db, None, "WEBHOOK_FAILED", f"{h['url']} {event}: {type(e).__name__}", username="system")
