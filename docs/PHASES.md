# Justice Ledger — Build Plan (phase by phase)

Backend: Python 3 (Flask) · Ledger: custom SHA-256 hash-chained blockchain · Store: SQLite + encrypted content-addressed vault

| Phase | Goal | Modules (report Table 6.1) | Deliverables | Exit test |
|---|---|---|---|---|
| 1. Foundation | Project skeleton, config, DB schema, app factory | — | `config.py`, `db.py`, `__init__.py` | App boots, `/api/health` OK |
| 2. Blockchain core | SHA-256 chain, Merkle root, proof-of-work, validation | Secure Storage & Blockchain Verification | `blockchain.py` | Tampering any block breaks `validate()` |
| 3. Secure storage | AES-GCM encrypted, content-addressed vault (IPFS-style) | Secure Storage | `storage.py` | Altered file bytes are detected |
| 4. Auth & RBAC | Password, OTP (TOTP), QR login, biometric-style challenge, roles | Authentication & Access Control, User/System Admin | `auth.py`, `routes_auth.py` | Role matrix enforced |
| 5. Core legal engine | Documents + versions, cases, hearings, evidence vault | Legal Document Mgmt, Case & Hearing, Evidence Vault | `routes_core.py` | Upload → hash on chain → verify |
| 6. Verification & sharing | QR verify, hash-compare verify, consent-based inter-org sharing | Verification & Secure Sharing | `routes_trust.py` | Share blocked without on-chain consent |
| 7. Audit & reports | Hash-chained activity log, analytics, CSV | Audit, Reports & Analytics | `audit.py`, reports routes | Log tamper detected; CSV exports |
| 8. AI layer | Forgery screening + legal assistant | AI Document Intelligence, AI Legal Assistant | `ai.py` | Edited PDF/image flagged |
| 9. Web UI | Login/QR, dashboard, vault, cases, reports, explorer | all | `static/` | End-to-end demo |
| 10. Test & harden | pytest suite, seed data, docs | — | `tests/`, `seed.py`, README | All tests pass |
| 11. Multi-node ledger | Validator-signed blocks, deterministic genesis, peers, replication, audit, heal | Secure Storage & Blockchain Verification | `network.py`, `routes_node.py` | Re-mined forgery detected by peers and healed |
| 12. Key management & IPFS | Envelope encryption, rotation, Shamir recovery, IPFS adapter | Secure Storage | `keys.py`, `sealed.py`, `keytool.py` | Rotation keeps CIDs/hashes; key recoverable from shares |
| 13. Contracts & custody | On-chain policy engine; evidence chain of custody | Verification & Secure Sharing, Evidence Vault | `contracts.py` | Edited contract source refused; replays match |
| 14. Proofs & disclosure | Per-user signatures, offline proof packages, salted-Merkle selective disclosure | Verification | `proof.py`, `redaction.py`, `usersign.py`, `verify_package.py` | Offline verifier accepts genuine, rejects altered |
| 15. Search, languages, interop | Concept search, Tamil/Hindi, API keys, webhooks, e-filing endpoint, SUS survey, passkeys | AI Layer, Admin | `search.py`, `legal_i18n.py`, `interop.py`, `routes_webauthn.py` | Least-privilege API; signed webhooks; real passkey login |
| 16. Hardening & deployment | CSP, rate limit, waitress, Docker, PWA, benchmarks | — | `hardening.py`, `serve.py`, `benchmark.py` | CSP-clean UI; benchmark report |
| 18. Grounded chatbot | Verbatim-cited answers, refusal when unsupported, verified LLM mode, chat UI, evaluation | AI Legal Assistant | `grounded.py`, `help_text.py`, `eval_assistant.py` | Unanswerable questions refused; corrupted AI answers rejected |
| 17. UI & verification | New views, real-browser E2E | all | `static/extras.js`, `tests/e2e_browser.py` | 26-check browser run, 0 JS/CSP errors |

## Status
Phases 1-21 implemented. 200 automated tests pass (`python -m pytest -q`); `tests/e2e_browser.py` drives a real Chromium through
upload, proof download, offline verification, selective disclosure, search, contract deployment, key rotation, SUS feedback and a
real WebAuthn passkey registration + passwordless sign-in. Not verified: real IPFS node, Docker build, LLM path, PostgreSQL, a physical
biometric sensor, real users. See `ENHANCEMENTS.md` and `ARCHITECTURE.md` §9.


## Phase 19 - Separate Administrator portal
Dedicated `#/admin` sign-in (password + mandatory TOTP with forced enrolment), distinct `admin` token kind with a 15-minute life, all other sign-in routes refuse admins, generic errors, lockout, audit events. 11 server tests + E2E. See README "Separate Administrator portal" for limits.


## Phase 20 - Profile menu, ownership verification, success animation, logo slot
Avatar menu + profile edit API (`PUT /api/auth/profile`), ownership attestation (`app/ownership.py`, signed, on-chain, re-verified), blockchain success animation, `/api/branding` + logo slot. Tests: `tests/test_ownership.py`.


## Phase 21 - Security audit and hardening
Full audit of secrets, authentication, access control, input handling, headers/configuration, database and dependencies; every finding, its fix and the remaining limits are in `SECURITY_AUDIT.md`. Headline fixes: object-level access control (`app/access.py`), revocable tokens, single-use OTP with lockout, step-up re-authentication, first-admin bootstrap, upload allowlist, SSRF guard, scrypt evidence keys, key files 0600, pypdf and Pillow upgraded (CVEs), pinned `requirements.lock`. Tests: `tests/test_security_audit.py` (34), total 181; browser E2E 38 checks.
