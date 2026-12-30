# Justice Ledger — eVault for Legal Records

B.Tech AI & Data Science final-year project · Vel Tech High Tech Dr. Rangarajan Dr. Sakunthala Engineering College
Team: Senthilnathan S, Tharun O, Yathavaraj M · Supervisor: Mr. M. Balaji

Python (Flask) backend · **custom SHA-256 blockchain** (Merkle roots, proof-of-work, validator-signed blocks, multi-node replication) · encrypted content-addressed vault with key rotation · on-chain smart-contract policies · RBAC + OTP / QR / **passkey** login · portable offline-verifiable proofs · selective disclosure · AI forgery screening + legal assistant (English / Tamil / Hindi) · web UI (installable PWA).

## Run it

```bash
pip install -r requirements.txt
python seed.py              # optional demo data (accounts below)
python run.py               # dev server  http://127.0.0.1:5000
python serve.py             # production WSGI server (waitress)
python -m pytest -q         # 129 tests
python demo_tamper.py       # every tamper-detection layer, live
python demo_network.py      # 3-node network: forged history detected and healed
python benchmark.py         # writes docs/BENCHMARK_RESULTS.md
python eval_assistant.py --write   # grounded-chat evaluation -> docs/ASSISTANT_EVAL.md
python tests/e2e_browser.py # real-browser test (needs Playwright + Chromium)
```

Demo accounts (`python seed.py` generates a random password and prints it once; set `JL_SEED_PASSWORD` to choose your own): `nandy` admin · `advocate1` member · `court_clerk` court · `police1` police · `registry1` registry · `efiling1` e-filing system.
Evidence keys: `cctv-key-001` (EV-001), `bank-key-002` (EV-002), `sms-key-003` (EV-003). **Delete demo accounts before any real use.** The first account ever registered becomes the administrator.

## Verify a document without trusting the server

```bash
python verify_package.py DOC-001-proof.json --file deed.pdf --genesis data/genesis.json
```
Needs only Python and `cryptography`. Download the package from a document's **Proof package** button. Passing `--genesis` (the consortium's genesis file) makes the validator identity checked against a list *you* trust.

## Multi-node network

Each institution runs a node. Copy the founder's `data/genesis.json` into a new node's data folder before first start, then add peers under **Network Nodes** (or `POST /api/node/peers`). `docker-compose.yml` sketches a 3-node setup (untested). Passkeys need HTTPS or `localhost`; behind a proxy set `JL_RP_ID` and `JL_ORIGIN`.

## Layout

```
app/blockchain.py   blocks, Merkle, PoW, Ed25519 validator signatures, genesis, chain validation
app/network.py      peers, signed requests, replication, audit, heal       routes_node.py
app/keys.py         versioned master keys, Shamir shares                   routes_keys.py   keytool.py
app/storage.py      AES-256-GCM vault, local or IPFS backend
app/contracts.py    on-chain policy contracts                              routes_contracts.py
app/proof.py        offline proof packages     app/redaction.py  salted-Merkle selective disclosure
app/usersign.py     per-user Ed25519 signatures   app/sealed.py  sealed-secret re-wrapping on rotation
app/help_text.py   help text for the floating assistant
app/grounded.py     grounded document Q&A (retrieval, citations, answer verification)
app/search.py       concept-expanded TF-IDF       app/legal_i18n.py  Tamil/Hindi glossary
app/interop.py      API keys, webhooks            routes_interop.py   routes_extra.py (proof/search/SUS/export)
app/routes_webauthn.py  passkeys                  app/hardening.py    CSP, headers, rate limiter
app/auth.py routes_auth.py routes_core.py routes_trust.py services.py ai.py audit.py db.py config.py
static/             app.js (core views) + extras.js (new views) · PWA manifest + service worker
tests/              129 pytest tests + e2e_browser.py          docs/  PHASES, ARCHITECTURE, ENHANCEMENTS, BENCHMARK_RESULTS
```

## Key API (all under `/api`)

Recovery: `POST /users/<id>/reset` (admin) or `python manage.py reset-user <username>` on the server. Disputes: `POST|GET /disputes`, `POST /disputes/<id>/resolve`. Auth: `POST /auth/register|login|otp/verify|qr-login`, `/auth/webauthn/register|login/options|verify` · Documents: `GET|POST /documents`, `/documents/<id>/versions|download|qr|proof|chunks|disclose` · Verify (public): `GET /verify/<DOC-001>`, `POST /verify/upload|package|disclosure` ·
Cases / hearings / evidence: `/cases`, `/hearings`, `/evidence`, `/evidence/<id>/custody` · Sharing: `/documents/<id>/consents`, `/share/requests` · Ledger: `/chain`, `/chain/validate`, `/chain/head` ·
Network & keys (admin): `/node/info|peers|validators|audit|heal`, `/keys/status|rotate|shares`, `/contracts`, `/contracts/executions` · Integration: `/interop/keys|webhooks`, `/interop/v1/filings|cases|documents/...` (accepts `X-API-Key`) · Other: `/search`, `/feedback`, `/me/export`, `/ai/screen|assistant`.

**Read `docs/ENHANCEMENTS.md` (what is and is not implemented) and `docs/ARCHITECTURE.md` §9 (limitations) before the viva.**


## Separate Administrator portal (`#/admin`)

Administrators no longer sign in on the normal page. Open `#/admin`:
1. username + password -> 2. authenticator (TOTP) code. An admin with no authenticator yet is forced to enrol one (QR + key) before getting any session.
- Every normal sign-in route (password, OTP, QR, passkey) **refuses** administrator accounts (HTTP 403) - they cannot be used to get an admin session.
- Admin requests need a distinct signed `admin` token (default **15-minute** life, setting `admin_token_minutes`, clamped 5-120); a forged/ordinary session token is rejected with 403.
- Wrong credentials of any kind give one generic error; lockout and the rate limiter apply; ADMIN_LOGIN / ADMIN_LOGIN_FAILED / OTP_ENABLED are in the activity log.
- `JL_ADMIN_SEPARATE=0` turns the separation off (used only by the legacy tests/seed/demo scripts). It cannot be changed through the settings API.
- The seeded demo admin (`nandy`) must enrol an authenticator on first portal sign-in.
- Honest limits: no passkey for admins; tokens are stateless so they expire but cannot be revoked early; first enrolment is protected by the password alone; the first account created on a fresh install still becomes admin.
- Tests: `tests/test_admin_portal.py` (11) + browser E2E (32 checks incl. enrol-by-QR-secret and code login). Full suite: 140 passed.


## Latest additions
- **Profile menu:** click the avatar (top right) for a menu with your details, *Edit profile* (name, email, phone, password change), My security and Activity log. Username/role stay admin-controlled. Changes are logged (`PROFILE_UPDATED`).
- **Government logo (top-left):** the supplied Tamil Nadu Government emblem is installed at `static/img/tn-logo.png` and shows on sign-in, the admin portal and the sidebar (delete the file to revert to the default icon).
- **Ownership verification on upload:** every web upload and new version needs (1) the password again (plus authenticator code if enabled), (2) a ticked declaration that you hold the original, optionally the issuing authority and registration no. The declaration is bound to the file's SHA-256, **signed with the uploader's key and stored inside the block**; `/api/verify/<doc>` re-checks it (`check.ownership.valid`). Wrong re-authentication blocks the upload (counts toward lockout). `JL_OWNERSHIP_REQUIRED=0` disables it (legacy scripts only; env-only).
  *Honest scope:* software cannot prove a paper original exists. This makes a false claim signed, re-authenticated and permanently attributable, on top of forgery screening and the duplicate-hash check. The e-filing API path is unchanged.
- **"Successfully Added" animation:** after a document/version is stored, linked blocks drop in, the new block glows with its hash prefix, a tick draws and the block number is shown (respects reduced-motion).
- Tests: 147 pytest + 35-check browser E2E.
- **Polish:** "Heal from majority" and "Rotate key" now ask for confirmation (Cancel/Esc do nothing); toasts are capped at 3 and click-to-dismiss; phone-width (390px) browser check added (no sideways scroll; profile menu and upload dialog stay on screen). E2E: 37 checks.
- **Welcome splash:** after every sign-in the scales-of-justice image (`static/img/justice-scales.png`) fades in with "Welcome, <name>" for ~2.4 s, then the dashboard appears; any click/key skips it and it never blocks clicks. E2E: 38 checks.

## Security
A full audit was carried out; see `docs/SECURITY_AUDIT.md` for every vulnerability found, how it was fixed, and what is still **not** solved (TLS termination, shared rate-limit store, HSM/KMS, custodial signing keys).
Operator checklist: run behind HTTPS and set `JL_TRUST_PROXY=1` (and `JL_PROXY_HOPS` = number of proxies in front, default 1); optionally pin `JL_ALLOWED_HOSTS`; never set `JL_ALLOW_DEBUG`; keep the `data/` folder private (mode 0700, never commit it); install with `pip install -r requirements.lock`; re-run `pip-audit -r requirements.lock` regularly.
