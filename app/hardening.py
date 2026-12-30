"""Transport/browser hardening: security headers + CSP, same-origin enforcement, host allow-list and rate limiting.

Rate limiting is per client IP over a sliding 60 s window, in three buckets (all limits are administrator settings with safe
bounds, see config.SETTING_BOUNDS):
  * auth    - /api/auth/*, /api/admin/*, public /api/verify*        (rate_limit_per_min, default 120)
  * heavy   - uploads, evidence, filings and AI calls               (heavy_rate_limit_per_min, default 30): these cost CPU
              (proof-of-work, PDF/image parsing) or money (LLM calls)
  * api     - everything else under /api                            (api_rate_limit_per_min, default 600)
Honest scope: the limiter lives in process memory, so with several worker processes each keeps its own count (the real
brute-force defence is the per-account lockout in the database); put a reverse proxy / WAF in front for volumetric abuse.
X-Forwarded-For / -Proto are ignored unless JL_TRUST_PROXY=1 (otherwise any client could spoof its way around the limit).

CORS: this API sets NO Access-Control-* headers, so browsers refuse cross-origin reads. State-changing requests that carry a
foreign Origin header are additionally rejected (defence in depth - authentication is a Bearer header, not a cookie, so
classic CSRF does not apply). JL_ALLOWED_ORIGINS (comma list) adds trusted front-end origins; JL_ALLOWED_HOSTS pins the Host header."""
import os, time
from collections import defaultdict, deque
from urllib.parse import urlparse
from flask import request, jsonify
from .db import get_db, get_setting

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
AUTH_PREFIXES = ("/api/auth/", "/api/admin/login", "/api/admin/otp", "/api/verify")
HEAVY = (("POST", "/api/documents"), ("POST", "/api/evidence"), ("POST", "/api/interop/v1/filings"), ("POST", "/api/ai/"),
         ("POST", "/api/share/requests"), ("POST", "/api/disputes"), ("POST", "/api/verify/upload"), ("GET", "/api/chain/validate"), ("GET", "/api/reports/"), ("GET", "/api/search"),
         ("GET", "/api/node/audit"))
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def _csv_env(name):
    return {x.strip().lower() for x in os.environ.get(name, "").split(",") if x.strip()}


def client_ip():
    """With JL_TRUST_PROXY=1 the address comes from X-Forwarded-For - but a proxy APPENDS the address it saw to whatever list the
    client sent, so the leftmost entries are attacker-controlled. We count from the right: JL_PROXY_HOPS (default 1) is how many
    trusted proxies sit in front of the app, and the entry they added is the real client."""
    xff = request.headers.get("X-Forwarded-For")
    if os.environ.get("JL_TRUST_PROXY") == "1" and xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        try:
            hops = max(1, int(os.environ.get("JL_PROXY_HOPS", "1")))
        except ValueError:
            hops = 1
        if len(parts) >= hops:
            return parts[-hops][:64]
    return request.remote_addr or "?"


def is_https():
    if request.is_secure:
        return True
    return os.environ.get("JL_TRUST_PROXY") == "1" and request.headers.get("X-Forwarded-Proto", "").lower() == "https"


def bucket_for(method, path):
    if any(method == m and path.startswith(p) for m, p in HEAVY):      # first: POST /api/verify/upload is anonymous AND heavy (it
        return "heavy", "heavy_rate_limit_per_min"                       # used to fall into the lenient 120/min 'auth' bucket)
    if path.startswith(AUTH_PREFIXES):
        return "auth", "rate_limit_per_min"
    if path.startswith("/api/"):
        return "api", "api_rate_limit_per_min"
    return None, None


def init(app):
    hits = defaultdict(deque)

    @app.before_request
    def host_and_origin_checks():
        hosts = _csv_env("JL_ALLOWED_HOSTS")
        if hosts and request.host.split(":")[0].lower() not in hosts:
            r = jsonify(error="host not allowed"); r.status_code = 400
            return r
        origin = request.headers.get("Origin")
        if origin and request.method not in SAFE_METHODS and request.path.startswith("/api/"):
            o = urlparse(origin)
            same = o.netloc.lower() == request.host.lower()
            if not same and origin.rstrip("/").lower() not in _csv_env("JL_ALLOWED_ORIGINS") and o.netloc.lower() not in {h for h in _csv_env("JL_ALLOWED_HOSTS")}:
                r = jsonify(error="cross-origin request refused"); r.status_code = 403
                return r
        return None

    @app.before_request
    def rate_limit():
        name, setting = bucket_for(request.method, request.path)
        if not name:
            return None
        limit = get_setting(get_db(), setting)
        now, key = time.monotonic(), (name, client_ip())
        q = hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limit:
            r = jsonify(error="too many requests - slow down and retry shortly")
            r.status_code = 429
            r.headers["Retry-After"] = str(max(1, int(60 - (now - q[0]))))
            return r
        q.append(now)
        if len(hits) > 5000:                                      # bound memory: drop idle clients
            for k in [k for k, v in hits.items() if not v or now - v[-1] > 60]:
                hits.pop(k, None)
        return None

    @app.after_request
    def headers(r):
        r.headers.setdefault("Content-Security-Policy", CSP)
        r.headers.setdefault("X-Content-Type-Options", "nosniff")
        r.headers.setdefault("X-Frame-Options", "DENY")
        r.headers.setdefault("Referrer-Policy", "no-referrer")
        r.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        r.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        r.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        r.headers.setdefault("Permissions-Policy", "camera=(self), publickey-credentials-get=(self), publickey-credentials-create=(self), geolocation=(), microphone=(), payment=(), usb=()")
        if request.path.startswith("/api/"):
            r.headers.setdefault("Cache-Control", "no-store")
            r.headers.setdefault("Pragma", "no-cache")
        if is_https():
            r.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return r
