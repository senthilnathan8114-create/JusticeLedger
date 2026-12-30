# Security audit - Justice Ledger

Scope: the whole repository (Flask API, SQLite store, custom SHA-256 blockchain, vault, front end, Docker files, dependencies).
Method: manual code review of every route and every table access, plus `bandit`, `pyflakes`, `vulture`, `pip-audit`, a secret scan of the tree,
a route-by-route anonymous-access sweep, and a real-browser end-to-end run (CSP violations fail the run).
Result of the first audit: 181 automated tests, 38 browser checks, `pip-audit` clean. After the second review (section 8): **200 tests, 40 browser checks**; `pip-audit` reports one Pillow advisory with no fixed release yet (section 8.3).

Severity: **Critical** = any logged-in user (or anonymous visitor) can read or change other people's data; **High** = account takeover or
bypass of a security control; **Medium** = abuse, information leak or hardening gap; **Low** = defence in depth.

## 1. Secrets and environment

| # | Finding | Sev. | Fix |
|---|---|---|---|
| 1.1 | Key files (ledger signing key, master key ring, session secret) were created with default permissions - readable by every local user | High | Created through `write_private()` (`O_EXCL`, mode 0600); process `umask(077)`; data directory mode 0700; key-ring directory 0700 |
| 1.2 | Authenticator (TOTP) secrets stored in plaintext in SQLite - a copy of the database would hand out every second factor | High | Sealed with the master key (`users.otp_secret`, `users.otp_pending`); legacy plaintext rows are sealed automatically at start-up |
| 1.3 | A fixed, published demo password (`Demo@1234`) in `seed.py` and the README | Medium | `seed.py` now generates a random password per run and prints it once (`JL_SEED_PASSWORD` to override) |
| 1.4 | No `.gitignore` / `.dockerignore`: keys, `data/`, `*.db` could be committed or baked into the image | Medium | Both added; Docker image now installs from the pinned `requirements.lock`, data dir is mode 0700 |
| 1.5 | A logo note (`static/img/README.txt`) sat inside the publicly served folder | Low | Moved to `docs/LOGO_NOTE.txt` |
| 1.6 | API keys | - | Checked: the only external key (`ANTHROPIC_API_KEY`) is read from the environment, never stored, logged or sent to the browser. No `.env` file exists |
| 1.7 | Git history | - | Checked: the project has no git repository, so there is no history to leak; a pattern scan of every file found no keys, tokens or private-key blocks |

## 2. Authentication and access control

| # | Finding | Sev. | Fix |
|---|---|---|---|
| 2.1 | **Broken object-level authorisation**: the `member` role held `doc.read`, so any member could list, open, download and share-inspect *every* member's documents | Critical | New `app/access.py`. A document is visible only to its owner, an administrator, or an organisation with an approved, ledger-recorded consent. Everyone else gets the same 404 as for a missing id (no existence oracle) |
| 2.2 | Any member could upload a new *version* of someone else's document | Critical | Owner-only; others get 404 |
| 2.3 | Cases, hearings, evidence, dashboard counts, reports, CSV exports, search results and the consent list were global | Critical | Every query is scoped: cases by creator / owned document / owned evidence (court, police, legal-service and admin keep case-wide read by design), evidence by creator or current custodian, consents by owner/grantor. Editing a case or hearing needs the creator or an administrator |
| 2.4 | Raw free-text feedback from every user readable by any member (`report.read`) | Medium | Administrators only |
| 2.5 | Blockchain explorer showed other people's usernames and file names (they live inside transactions); `?limit=-1` meant "no limit" in SQLite and dumped the entire chain | High | Non-admins get a redacted view (hashes, links, tx type/ref, document hash); limits are validated 1-100 |
| 2.6 | Public verification leaked the document title, and let anonymous callers trigger outbound peer look-ups | Medium | Title removed from public answers; peer look-ups need a signed-in caller |
| 2.7 | Session tokens could not be revoked: a stolen token lived until expiry, even after logout or a password change | High | Per-user session version (`users.tver`) is embedded in every token; logout, password change and re-enrolment bump it |
| 2.8 | One-time codes could be brute-forced without lockout and replayed within their window | High | Failure counter with lockout; each code is accepted once (`otp_last_step`) |
| 2.9 | A stolen session could add its own passkey, replace the authenticator or manage keys | High | Step-up: the password (and the current code when replacing an authenticator) is required again. The UI now asks for it |
| 2.10 | On a fresh install the first visitor to the register page became administrator | High | First-admin bootstrap: only from the machine itself, or with a one-time code printed in the server log |
| 2.11 | The home-made "biometric" login: its challenge was a stateless signed token (replayable while valid), there was no lockout, and a key could be registered without re-confirming the password | High | Endpoints removed; real WebAuthn passkeys (server-issued single-use challenges, user verification required, password step-up to register) replace them |
| 2.12 | Login timing / messages revealed whether a username exists | Medium | Dummy hash check for unknown users, generic error text |
| 2.13 | Weak password rules; unbounded length (hash-cost DoS) | Medium | 8-128 chars, letters + digits, common-password and username checks. Hashing is werkzeug's salted scrypt |
| 2.14 | Evidence keys stored as a single salted SHA-256 - trivial to brute-force offline | Medium | scrypt (N=2^14); old rows verify and are upgraded on next successful use |
| 2.15 | Admin settings accepted any value (e.g. rate limit 0, absurd lockouts) | Low | `SETTING_BOUNDS` validation |
| 2.16 | User objects returned to the browser could include hashes/secrets | Medium | `_public()` strips `pw_hash`, OTP fields, `tver`, signing keys |
| 2.17 | "Hide my admin routes" | - | Hiding a URL is not a control, so it was not relied on. Instead: the administrator signs in through a separate portal that issues a different token *kind*; ordinary sign-in refuses admin accounts; every `/api/*` route (except the deliberate public ones) answers 401/403 to anonymous callers - this is asserted for **every registered route** by `test_every_api_route_requires_authentication_unless_listed_public` |

Role-based access control: permission matrix in `app/config.py` (`PERMISSIONS`) decides *what kind* of action a role may perform;
`app/access.py` decides *which records*. Both are enforced server-side; the UI only hides buttons.

## 3. Input and API protection

| # | Finding | Sev. | Fix |
|---|---|---|---|
| 3.1 | JSON bodies that were not objects (`[]`, `"x"`, `5`) crashed handlers (HTTP 500) | Medium | `body()` returns `{}` for non-objects; `BadInput` -> HTTP 400 |
| 3.2 | Unbounded strings and free-form enums (case/hearing status) | Medium | `clean()` length caps and allowed-value lists |
| 3.3 | Uploads of any type under any name (HTML/SVG/script/exe), client-chosen MIME type, path-like names | High | Extension allowlist (documents and evidence), sanitised base file name, server-chosen MIME type, always `Content-Disposition: attachment` + `nosniff` |
| 3.4 | CSV export formula injection (`=`, `+`, `-`, `@`) | Medium | Cells are neutralised, now including leading tab / CR |
| 3.5 | Rate limiting | Medium | Per-IP limiter with three buckets: auth (strict), heavy (uploads, AI, search, reports, chain validation) and general API; limits are admin-settable within bounds. `X-Forwarded-For` is honoured only with `JL_TRUST_PROXY=1` |
| 3.6 | Cross-site request forgery | Low | API uses bearer tokens (not cookies), so classic CSRF does not apply; in addition, `Origin`/`Host` of state-changing requests are checked and a test pins it |
| 3.7 | XSS | Medium | Every user-supplied value is passed through `esc()` before it enters `innerHTML` (reviewed; dialog titles are escaped inside `modal()`); CSP forbids inline and third-party script, so an injected `<img onerror>` cannot run |
| 3.8 | SSRF: webhook and peer URLs could point at cloud-metadata services, and redirects were followed | High | Scheme/host checks, link-local/unspecified/multicast refused, **re-checked at send time**, redirects disabled |
| 3.9 | `assert` used for verification logic (removed under `python -O`) | Low | Explicit `raise` |
| 3.10 | Non-numeric / negative numbers in query strings caused 500s or unbounded queries | Medium | `qint()` everywhere (`limit`, `offset`, `from`, `version`) |

## 4. Configuration and headers

* **CORS:** not enabled at all (no `Access-Control-*` headers), so other websites cannot call the API from a browser. Tested.
* **Headers on every response:** `Content-Security-Policy` (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`),
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  `Permissions-Policy`, `Cache-Control: no-store` on `/api/*`, and `Strict-Transport-Security` when served over HTTPS.
* **Debug mode:** forced off; only an explicit `JL_ALLOW_DEBUG=1` can enable it. Unhandled errors return a generic message; details go to the server log only.
* **Known remaining weakness:** `style-src` still allows `'unsafe-inline'` because the UI uses inline `style=` attributes. Scripts are not affected.

## 5. Database and dependencies

* All SQL uses bound parameters. The few f-string queries interpolate only constants from this code base (table/column names from fixed tuples); each is annotated and
  `bandit`'s remaining B608 notes are those lines. SQLite runs with `trusted_schema=OFF` and `secure_delete=ON`.
* Sensitive columns (document text, OTP secrets, webhook secrets, per-file keys) are sealed with the key ring.
* **Dependencies - `pip-audit` on the exact pinned set found real problems:** `pypdf 6.17.0` (7 CVEs) -> **7.2.0**; `Pillow 12.3.0` (3 advisories) -> **13.0.0**. Re-audit: *No known vulnerabilities found*.
* `requirements.txt` now lists only packages the application imports (floors = audited versions); `requirements.lock` pins the full tree; `requirements-dev.txt` holds `pytest`, `reportlab`, `playwright`.
* Unused imports removed from the application code; `pyflakes` is clean for `app/`.

## 6. What is NOT solved (be honest in the viva)

1. **TLS is not terminated by the app.** Run it behind a reverse proxy (nginx/Caddy) with HTTPS and set `JL_TRUST_PROXY=1`.
2. **The rate limiter is in memory, per process.** Fine for one server; several workers or nodes need a shared store (Redis) or proxy-level limits.
3. **The master key is a file on the same server.** Production needs an HSM / cloud KMS; the SQLite file is not encrypted as a whole (sensitive columns are).
4. **Per-user signing keys are custodial** (held by the server), so a full server compromise could sign as users. Passkey-based signing would remove this.
5. **Consensus is proof-of-authority, not Byzantine-fault-tolerant**; colluding validators could rewrite history (peers would still detect divergence).
6. **`/api/node/info`, `/api/chain/head`, public verification** are public on purpose (peers and citizens must be able to verify); they reveal hashes and chain height, not content.
7. **No malware scanning** of uploaded files; the allowlist and forced-download reduce, not remove, the risk.
8. Docker compose file is still untested in the build sandbox.
9. A security audit by the author and a tool is not a penetration test; have a third party test before real use.

## 7. Checking it yourself

```
python -m pytest -q                       # 200 tests, including tests/test_security_audit.py
python tests/e2e_browser.py               # 40 checks, real browser, fails on CSP violations (needs playwright)
pip-audit -r requirements.lock            # dependency vulnerabilities
bandit -r app -ll                         # static analysis
```

## 8. Second review: attacking the finished system

After the first audit I attacked the running app as an outsider and as a malicious member. Nine problems were confirmed; eight were code-fixable and are fixed, each with a regression test that fails on the old code.

| # | Weakness found | Impact | Fix |
|---|---|---|---|
| 1 | The first person to upload a file became its recorded owner, and a duplicate upload returned the existing DOC number | Squatting on someone else's document; leaks internal numbers | A duplicate gets 409 with no number and no owner. `POST /api/disputes` lets the real holder file a signed claim; an administrator decides (keep / transfer); every step is a ledger transaction. Documents show an ownership status: declared, verified or disputed |
| 2 | `/api/verify/DOC-001`, `DOC-002`... and the QR code were public | Anyone could count and enumerate every document, with hash and timestamp | Public pages use a random 80-bit `public_ref`; DOC numbers only work when signed in; the QR route needs a session |
| 3 | 5 wrong passwords from anyone locked the real owner out | Targeted denial of service | Lockout is per (account, IP). The account-wide lock needs 5x the failures and spares IPs that signed in successfully in the last 30 days |
| 3b | (found while fixing 3) Re-entering the correct password reset the authenticator-code counter | Unlimited 6-digit guessing | Counters are cleared only after the second factor |
| 4 | Concurrent first uploads on an empty database could fail | Crash on first use | Genesis creation re-checks the height under the lock and tolerates the loser of the race. (Block appends were already serialised.) |
| 5 | Behind a proxy, `JL_TRUST_PROXY=1` trusted the **leftmost** X-Forwarded-For value, which the client controls | Rate limiting fully bypassable | The rightmost trusted hop is used; `JL_PROXY_HOPS` sets how many proxies you run |
| 6 | Node-to-node signature covered only `ts|method|path` | A captured request could be replayed for 120 s or have its body swapped | Signature now covers a SHA-256 of the body and a one-time nonce; used nonces are stored in SQLite (`node_nonces`) and replays are refused |
| 7 | No way to recover a lost password or authenticator | A lost administrator device meant permanent lockout | `POST /api/users/<id>/reset` (admin) and `python manage.py reset-user <name>` (server console): one-time temporary password, authenticator removed, sessions revoked, forced password change, audit entry |
| 8 | Anonymous `/api/verify/upload` accepted 25 MB at 120/min | Cheap bandwidth/CPU abuse | 10 MB cap (`JL_VERIFY_MAX_MB`), moved to the 30/min heavy bucket; PDF text extraction limited to 300 pages and DOCX XML to 30 MB |

### 8.1 Residual limits (design, not code)
No trusted timestamp (the ledger proves order, not wall-clock time); a single operator is trusted for key custody; revoking consent is not retroactive for data already shared; the AI assistant has not been tested against prompt injection; ownership remains a declaration until an administrator verifies the paper original.

### 8.2 Lockout trade-off
A lockout that cannot be abused and also stops guessing does not exist. The per-IP design makes denial of service cost the attacker one IP per victim and keeps the owner's usual location working, at the price of allowing slow distributed guessing, which is why the password policy and the 5x account-wide limit remain.

### 8.3 Open dependency advisory
`pip-audit` lists Pillow 13.0.0 (GHSA-rr9w-vmjp-9cg9, ImageMath integer divide). No fixed release exists. The application never calls `ImageMath`; Pillow is used only for image difference in forgery screening. Re-run `pip-audit` and upgrade when a fix ships.
