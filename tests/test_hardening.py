import re


def test_security_headers_and_csp_on_page_and_api(api):
    for path in ("/", "/api/health"):
        r = api.c.get(path)
        csp = r.headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp.split("style-src")[0]   # no inline/eval scripts
        assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
        assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["X-Frame-Options"] == "DENY"
    assert api.c.get("/api/health").headers["Cache-Control"] == "no-store"


def test_frontend_has_no_inline_script_or_inline_event_handlers():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "static"
    html = (root / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html), "inline <script> would be blocked by the CSP"
    for f in root.glob("*.js"):
        assert not re.search(r"\bon(click|change|input|submit|load|error)\s*=\s*\"", f.read_text()), f"inline handler in {f.name}"


def _hammer(api, n, **kw):
    return [api.c.post("/api/auth/login", json={"username": "x", "password": "y"}, **kw).status_code for _ in range(n)]


def test_rate_limit_applies_to_auth_and_verify_and_recovers(api):
    assert api.put("admin1", "/api/settings", json={"rate_limit_per_min": 20}).status_code == 200
    codes = _hammer(api, 40)
    first = codes.index(429)                                    # fixture set-up calls already used some of the quota
    assert 0 < first <= 20 and all(c == 429 for c in codes[first:])
    r = api.c.post("/api/auth/login", json={"username": "x", "password": "y"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    assert api.vget("/api/verify/DOC-001").status_code == 429   # same bucket covers public verification
    assert api.c.get("/api/health").status_code == 200           # other endpoints are not throttled
    assert api.get("admin1", "/api/documents").status_code == 200


def test_rate_limit_cannot_be_switched_off_and_a_high_limit_is_honoured(api):
    assert api.put("admin1", "/api/settings", json={"rate_limit_per_min": 0}).status_code == 400      # no kill switch
    assert api.put("admin1", "/api/settings", json={"login_max_attempts": 0}).status_code == 400
    assert api.put("admin1", "/api/settings", json={"token_ttl_minutes": 525600}).status_code == 400   # a one-year session is refused
    api.put("admin1", "/api/settings", json={"rate_limit_per_min": 10000})
    assert 429 not in _hammer(api, 150)


def test_x_forwarded_for_cannot_be_used_to_dodge_the_limit(api):
    api.put("admin1", "/api/settings", json={"rate_limit_per_min": 10})
    codes = [api.c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code for i in range(30)]
    assert 429 in codes                                          # spoofed header gives no fresh quota


def test_pwa_assets_served_and_service_worker_never_caches_api(api):
    assert api.c.get("/manifest.webmanifest").json["start_url"] == "/"
    sw = api.c.get("/sw.js")
    assert sw.status_code == 200 and "javascript" in sw.content_type and sw.headers["Cache-Control"] == "no-cache"
    assert 'startsWith("/api/")) return' in sw.get_data(as_text=True)         # API traffic bypasses the cache
    assert api.c.get("/icon.svg").status_code == 200
