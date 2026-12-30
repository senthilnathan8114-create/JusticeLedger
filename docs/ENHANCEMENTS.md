# Future enhancements — what was built, what was not

Status of every enhancement discussed for the project. **Done** means implemented, wired to the blockchain where relevant, and covered by automated tests (see the test column). **Partial** and **Not done** state exactly what is missing — please quote these limits in the viva rather than the headline.

## Implemented

| Enhancement | What exists | Blockchain integration | Tests / proof |
|---|---|---|---|
| **Multi-node permissioned network** | Peers, signed node-to-node requests (Ed25519 + timestamp), push replication, catch-up sync, audit, heal-from-majority, validator add/remove | Blocks are signed by authorised validators (proof-of-authority); validator set changes are on-chain `VALIDATOR_ADD/REMOVE` transactions; deterministic genesis | `test_network.py`; `demo_network.py` (re-mined forgery passes the attacked node's own check, peers detect it, majority heals); two real server processes peered over HTTP |
| **Key management** | Per-file data keys sealed by a versioned master key (AES-256-GCM); rotation; Shamir k-of-n recovery shares (`keytool.py`) | `KEY_ROTATION` and `KEY_SHARES_ISSUED` are recorded with a key commitment (never the key); rotation re-seals every dependent secret so nothing is locked out | `test_keys_ipfs.py`; browser E2E rotates the key and re-verifies a document |
| **IPFS storage adapter** | `JL_IPFS_API=http://host:5001` switches the vault to an IPFS node; content addresses and hashes are unchanged | CID is inside the signed `DOC_VERSION` transaction | Tested against a **fake** IPFS HTTP server only — see "Not verified" |
| **Smart contracts** | On-chain policy engine (`SHARE_POLICY`: allowed orgs, approvals, consent expiry, daily limit); code hash recorded at deployment; anyone can replay decisions | `CONTRACT_DEPLOY` / `CONTRACT_EXEC`; execution refused if source changed after deployment | `test_contracts_custody.py`; UI shows "code matches chain" and replay status |
| **Evidence chain of custody** | Every hand-over is a ledger transaction; continuity check | `CUSTODY` transactions | `test_contracts_custody.py` |
| **Per-user digital signatures** | Each user has an Ed25519 key (private half sealed under the master key); uploads are signed by the institution **and** the person | Signature + public key are in the `DOC_VERSION` transaction; verification fails on a bad personal signature | `test_proof_disclosure.py` |
| **Portable proof packages** | Downloadable `jl-proof-v1` JSON: transaction, Merkle path, block header, validator signature. `verify_package.py` checks it **offline** with only Python + `cryptography` | Everything checked is chain data | Tests + browser E2E (UI-downloaded proof verified by the offline CLI) |
| **Selective disclosure / redaction** | Salted-Merkle commitment over document lines; owner reveals chosen lines with proofs, others stay hidden | `content_root` on the `DOC_VERSION` transaction; each disclosure is a `DISCLOSURE` transaction | `test_proof_disclosure.py`; E2E verifies a disclosure offline and rejects a tampered one |
| **Smarter search** | TF-IDF + curated legal concept expansion over sealed (encrypted) text, Unicode-aware; permission-filtered | — | `test_proof_disclosure.py`, E2E |
| **Regional languages** | Tamil and Hindi: legal-term glossary assistant, Tamil/Hindi query terms in search | — | `test_regional_languages.py` |
| **Grounded document chat** | Ask questions about one document. Offline engine returns the document's own lines with line numbers or "not found"; optional LLM mode is verified (quotes, numbers, negation, wording) and discarded if it fails | Citations use the same numbered lines committed on-chain (`content_root`), so cited lines can be disclosed and proven | `test_grounded_chat.py` (29 tests, fake LLM), `eval_assistant.py` → `docs/ASSISTANT_EVAL.md`, browser E2E |
| **Floating AI assistant** | "✦ Ask AI" button on every screen once signed in; opens a chat panel that can answer *how to use the app* (from a fixed help text, `help_text.py`) or questions about any document the user can view; English/Tamil/Hindi; Esc closes | Same grounded engine and on-chain line citations | `test_grounded_chat.py`, browser E2E |
| **Interoperability** | API keys (hashed, `X-API-Key`), least-privilege `efiling` role, filing endpoint, case/proof/status endpoints, HMAC-signed webhooks with replay protection and SSRF guard | Filings go through the normal pipeline, so they are hashed, signed and mined like any upload | `test_interop.py` |
| **Passkeys (WebAuthn)** | Fingerprint / face / device-PIN login via the browser's platform authenticator; user verification required; single-use DB-backed challenges | Login events in the hash-chained activity log | `test_webauthn_server.py` + **real WebAuthn ceremony in Chromium with a virtual authenticator** (register + passwordless sign-in) |
| **Hardening** | CSP (no inline scripts), security headers, per-IP rate limiter (admin-tunable), no `X-Forwarded-For` trust by default | — | `test_hardening.py` |
| **Deployment** | `serve.py` (waitress), `Dockerfile`, 3-node `docker-compose.yml`, installable PWA with an offline shell that never caches `/api` | — | serve.py smoke-tested; Docker files **not built** (see below) |
| **Pilot tooling** | SUS questionnaire, scoring, per-task timings, summary with a small-sample warning | — | `test_proof_disclosure.py` |
| **Benchmarks** | `benchmark.py` → `docs/BENCHMARK_RESULTS.md` | — | measured on the build machine |

## Security hardening (Phase 21)
Object-level access control, revocable sessions, single-use OTP + lockout, step-up password, bootstrap of the first admin, upload allowlist, SSRF guard, scrypt evidence keys, encrypted OTP secrets, private key files, dependency CVE fixes. See `SECURITY_AUDIT.md`.

## Not done, and why

| Item | Status |
|---|---|
| Hardware security module / cloud KMS for the master key | **Not done.** The master key is a file. The code path (`KeyRing`) is the integration point; a KMS needs a real account and credentials. |
| RFC 3161 trusted timestamping | **Not done.** Needs an external timestamp authority (network access). Block timestamps are the validators' clocks. |
| Legally valid e-Sign / Class-3 DSC signatures | **Not done.** The per-user signatures are *custodial* (the server holds each user's key). They prove which account signed, not a CCA-licensed identity. Court acceptance needs real PKI. |
| Push notifications | **Not done.** Webhooks cover system-to-system events; browser/phone push needs a push service and VAPID keys. |
| A real pilot with real users | **Not possible from here.** The SUS tooling is ready; the scores must come from real advocates and clerks. |
| PostgreSQL | **Not done / not tested.** SQLite (WAL) only. |
| Zero-knowledge proofs | **Not done.** Selective disclosure (Merkle) covers the common "show only these lines" need without ZKPs. |
| Byzantine-fault-tolerant consensus | **Not done.** Proof-of-authority: a colluding **majority** of validators can rewrite history. |

## Built but not verified against the real thing

* **Real IPFS** — adapter tested only against a fake HTTP server.
* **Docker / compose** — files written, never built (no Docker in the build environment).
* **LLM assistant** (`ANTHROPIC_API_KEY`) — never called against the real API. Its verification layer is tested with a scripted fake model; real model behaviour is unmeasured. **"Never hallucinates" cannot be promised for any LLM**: the design makes invented quotes, numbers and most inversions get discarded, but a faithful quote used to support a wrong *conclusion* can slip through, so quotes are always shown beside AI wording. Heavy paraphrase is rejected on purpose (fail closed). `Explain legal terms` with an LLM is usually rejected for the same reason and falls back to the vetted glossary.
* **Assistant accuracy** — measured only on 6 small English documents I wrote (`docs/ASSISTANT_EVAL.md`): on the one fully held-out round it answered 18/22 answerable questions correctly and refused 12/12 unanswerable ones; all 4 misses were refusals. No OCR (scanned PDFs give no text); Tamil/Hindi Q&A is lightly tested.
* **Tamil/Hindi text** — glossary-based, not machine translation; a legal translator must review it before real use.
* **Forgery screening** — rule-based heuristics; the benchmark's regression set is synthetic and is **not** an accuracy figure.
* **WebAuthn with a physical sensor** — tested with Chromium's virtual authenticator (full protocol, no real fingerprint reader). Needs HTTPS or localhost; set `JL_RP_ID` / `JL_ORIGIN` when deployed behind a proxy.


| Separate admin login (`#/admin`, mandatory TOTP, 15-min admin tokens) | Implemented and tested (server + real browser). Not covered: admin passkeys, early token revocation. |


| Upload ownership verification (re-auth + signed on-chain declaration) | Implemented and tested; cannot prove a physical original exists |
| Profile menu and editing | Implemented and tested |
| Blockchain "Successfully Added" animation | Implemented; browser-verified |
| Tamil Nadu Government logo | Slot implemented; the image file must be supplied by you |
