# Justice Ledger — Architecture

Implements the system described in the project report (Ch. 4–6): ten modules in three layers around a
hybrid *off-chain storage + on-chain SHA-256 hash* design.

## 1. Layered view (report Fig. 5.2)

```
+--------------------------------------------------------------------------------+
|  AI LAYER      ai.py                                                           |
|  AI Document Intelligence (forgery screening)  |  AI Legal Assistant            |
|  +----------------------------------------------------------------------------+ |
|  |  TRUST LAYER                                                               | |
|  |  Auth & RBAC (auth.py, routes_auth.py) | Secure Storage & Blockchain        | |
|  |  Audit/Reports (audit.py)              |   (storage.py, blockchain.py)      | |
|  |  Verification & Sharing (routes_trust) | User/System Admin (routes_auth)    | |
|  |  +----------------------------------------------------------------------+  | |
|  |  |  CORE LEGAL ENGINE  (routes_core.py + services.py)                   |  | |
|  |  |  Legal Documents + versions | Cases & Hearings | Evidence Vault      |  | |
|  |  +----------------------------------------------------------------------+  | |
|  +----------------------------------------------------------------------------+ |
+--------------------------------------------------------------------------------+
```
Each layer only relies on the one inside it: AI runs on records the trust layer has already protected.

## 2. Component / deployment view

```
 Browser (static/ - vanilla JS SPA)
     |  HTTPS + Bearer token (itsdangerous-signed, expiring)
     v
 Flask app (app/)  ------------------------------------------------------------
   routes_auth  routes_core  routes_trust  routes_node  routes_keys  routes_contracts
   routes_extra  routes_interop  routes_webauthn          <- HTTP/JSON API (/api/*)
   hardening.py (CSP, headers, rate limit)   network.py (peers, replication, audit, heal)
        |             |              |
        +-------------+--------------+
                      v
   services.py  (store_version / verify_version / share visibility)
      |            |               |                  |
      v            v               v                  v
  ai.py       storage.py      blockchain.py        audit.py
  screening   Vault           Ledger               hash-chained
  + assistant AES-256-GCM,    SHA-256 blocks,      activity log
              content address Merkle, PoW
      |            |               |                  |
      +------------+-------+-------+------------------+
                           v
                SQLite (users, cases, hearings, documents, doc_versions,
                        evidence, consents, share_requests, activity, blocks, settings)
                + vault/ directory (encrypted blobs, named by CID)
```

## 3. The blockchain (blockchain.py)

* **Block header** = `{index, timestamp, prev_hash, merkle_root, nonce, difficulty}`.
* **Block hash** = `SHA-256(canonical-JSON(header))`; must start with `difficulty` hex zeros (light proof-of-work, admin-tunable).
* **Merkle root** = SHA-256 binary tree over transaction hashes — editing any transaction changes the root.
* **Transactions** (only hashes + metadata, never file content):

| Type | Written when | Key fields |
|---|---|---|
| `DOC_VERSION` | a document/version is accepted | doc_no, version, **sha256**, cid, uploader, Ed25519 signature |
| `EVIDENCE_REGISTER` | evidence added | ev_no, file_sha256, cid |
| `CONSENT_GRANT` / `CONSENT_REVOKE` | owner grants/revokes sharing | doc_no, org_role, grantor |
| `SHARE_DECISION` | admin validates/rejects a request | doc_no, org_role, decision |
| `ACCESS_LOG` | download, evidence access/lock, AI read | action, by |
| `VALIDATOR_ADD` / `VALIDATOR_REMOVE` | admin changes who may sign blocks | node_id, name |
| `KEY_ROTATION` / `KEY_SHARES_ISSUED` | master key rotated / recovery shares issued | versions, **commitment** (never the key) |
| `CONTRACT_DEPLOY` / `CONTRACT_EXEC` | policy deployed / a decision made | code_hash, params, inputs, result |
| `CUSTODY` | evidence handed over | ev_no, from, to |
| `DISCLOSURE` | owner reveals chosen lines of a document | doc_no, line numbers, recipient, purpose |

* `Ledger.validate()` re-derives every hash, link, Merkle root and PoW and reports the exact block at fault.

## 4. Document pipeline (report Fig. 4.2)

```
upload -> AI screening --(risk >= threshold)--> REJECTED + FLAGGED (nothing stored, nothing on chain)
              | pass
              v
        duplicate check (same SHA-256 already registered? -> 409)
              v
        AES-256-GCM encrypt -> vault, CID = "jl" + SHA-256(ciphertext)
              v
        Ed25519 sign {doc_no, version, sha256, uploader, cid}
              v
        DOC_VERSION tx -> mined into a block -> QR code issued (public verify URL)

verify (QR scan or upload)  ->  recompute SHA-256 of the stored/uploaded file
        compare with the hash ON THE LEDGER (not just the DB copy) + check signature + chain validity
        equal -> VERIFIED     different -> TAMPERING DETECTED
```

## 5. Consent-based sharing (report Fig. 5.1, steps 1–9)

1. Owner stores record (encrypted vault) → 2. **CONSENT_GRANT** written to ledger →
3. Organisation files a request (no consent ⇒ status `consent_required`, i.e. step 9 "request additional consent") →
4–5. Administrator validates against the consent **found on the ledger** (a consent row planted directly in the DB without a chain record is ignored — tested) →
6. **SHARE_DECISION** on ledger → 7. Organisation downloads from the vault →
8. Every access is an `ACCESS_LOG` transaction the owner can inspect. Revoking consent ends access immediately.

## 6. Security architecture (report §5.5)

| Concern | Mechanism |
|---|---|
| Authentication | scrypt password hashes; TOTP OTP; admin-issued **single-use 10-min QR**; **WebAuthn passkeys** (biometric/PIN, user verification required); lockout after repeated failures |
| Authorisation | RBAC permission matrix in `config.py` (`@login_required(perm)`) says what *kind* of action a role may do; `app/access.py` says *which records*: owners see their own documents, cases follow creator/owned-item rules, evidence follows creator/custodian, organisations see only consented documents. Non-owners get 404, never 403 (no existence oracle) |
| Integrity | SHA-256 on ledger; content-addressed vault; GCM authentication tag; Ed25519 institutional signatures; Merkle chain |
| Confidentiality | AES-256-GCM at rest; evidence keys stored only as a salted **scrypt** hash, constant-time compare; OTP secrets sealed under the master key; key files mode 0600; 3 wrong keys ⇒ 30 s lock (configurable) |
| Accountability | hash-chained activity log + on-chain access log |
| Web | all rendered text HTML-escaped (XSS tested); CSP `script-src 'self'`, nosniff, frame-deny, no CORS; 3-bucket per-IP rate limit, Origin/Host checks; CSV formula-injection neutralised; upload size cap + file-type allowlist + forced download; SSRF guard (no link-local targets, no redirects); revocable sessions; step-up password for sensitive changes. Full list: `SECURITY_AUDIT.md` |

## 7. Requirement traceability (report Table 6.1 → code)

| Module | Where | Tests |
|---|---|---|
| Legal Document Management | `routes_core.py` (documents, versions) | `test_upload_*`, `test_duplicate_and_versioning` |
| Case & Hearing Management | `routes_core.py` | `test_cases_hearings_dashboard_reports` |
| Evidence Vault | `routes_core.py` (evidence) | `test_evidence_*` |
| Authentication & Access Control | `auth.py`, `routes_auth.py` | `test_otp_flow`, `test_qr_login_single_use`, `test_biometric_*`, `test_rbac_matrix` |
| Secure Storage & Blockchain Verification | `storage.py`, `blockchain.py`, `services.py` | `test_ledger_vault.py`, `test_*tamper*` |
| Audit, Reports & Analytics | `audit.py`, `routes_trust.py` | `test_activity_log_chain_and_tamper`, CSV tests |
| Verification & Secure Sharing | `routes_trust.py` | `test_consent_based_sharing_flow` |
| User & System Administration | `routes_auth.py` (users, settings) | `test_rbac_matrix` |
| AI Document Intelligence | `ai.screen_document` | `test_forgery_screening_*`, `test_edited_image_*` |
| AI Legal Assistant | `ai.assist` | `test_ai_assistant_local_engine` |

## 8. Network, keys, proofs and contracts (added in the enhancement phases)

* **Proof-of-authority network.** Each block carries the producing node's Ed25519 signature; the genesis block lists the initial validators and later changes are `VALIDATOR_*` transactions. A node accepts a block only if it is correctly linked, meets proof-of-work and is signed by a currently authorised validator. Peers talk over signed, timestamped requests (replay-limited). `Net.audit()` compares chains and reports the first divergent block; `Net.heal()` adopts the longest valid chain **only with a strict majority** of agreeing holders (a two-node tie is reported, not guessed).
* **Envelope encryption.** Each file has its own random data key, sealed under a versioned master key (AES-256-GCM). Rotation re-seals data keys only, so file bytes, hashes and content addresses never change. Everything else sealed under the master key (search text, user signing keys, redaction secrets, webhook secrets) is re-sealed in the same operation (`sealed.py`) so rotation cannot lock the system out. Shamir sharing (GF(2^521−1)) splits the master key for custodians.
* **Two signatures per record.** The institution (node key) and the uploading person (per-user key) both sign `{doc_no, version, sha256, uploader, cid}`; both are on-chain. The person's private key is held server-side (custodial).
* **Proof packages (`jl-proof-v1`).** transaction + Merkle path + block header + validator signature + signatures. `verify_package.py` re-derives each check with only `cryptography`; supplying the genesis makes the validator list the verifier's own.
* **Selective disclosure (`jl-disclosure-v1`).** The document text is split into lines; leaf = SHA-256(`JL-LEAF|salt|index|text`) with a per-version secret salt; the Merkle root (`content_root`) is on-chain. Revealing a line means giving its text, index, salt and sibling hashes; unrevealed lines stay unguessable because of the salt.
* **Smart contracts.** Deterministic pure functions (no clock/randomness/I-O); the SHA-256 of the source is stored at deployment; each execution records its inputs and result so anyone can replay it. This is a purpose-built rules engine, not an EVM.
* **Grounded document chat (`grounded.py`).** The text is split into the same numbered lines committed on-chain and merged into sentence-like passages. Retrieval scores each passage by the idf-weighted share of the question's content words it covers (direct word or same-meaning legal synonym = full credit, legal-concept relative = half; "when/how much/how long/who" additionally require a date/amount/duration/name in the passage). Below the threshold the answer is "not found". Offline mode returns the passages verbatim. LLM mode (only if a key is set) sees only the top retrieved passages, at temperature 0, with the document marked as data; its JSON answer must carry verbatim quotes and passes `verify_llm_answer` (quote ∈ cited passage, numbers ⊆ cited lines, negation count matches, per-sentence and total novel-word limits) or is replaced by the verbatim passages.
* **Interoperability.** API keys (hashed, least-privilege `efiling` role) and HMAC-signed webhooks; filings reuse the normal store pipeline.
* **Passkeys.** WebAuthn (`py_webauthn`) with user verification required and single-use, 5-minute, database-held challenges. The server stores only the public key and counter.
* **Hardening.** CSP `script-src 'self'` (the UI uses no inline scripts), nosniff/frame/referrer headers, in-process per-IP rate limiter.

## 9. Honest limitations (state these in the viva)

1. **Proof-of-authority, not BFT.** With several independent validators the chain is tamper-*evident* to every participant and a single insider cannot rewrite history unnoticed (`demo_network.py`). But if a **majority** of validators collude they can rewrite it, and the network has no protection against validators that are merely faulty in arbitrary ways. A single-node deployment is only tamper-*evident*, not tamper-*proof*.
2. **IPFS** is supported through an adapter that was tested only against a fake HTTP server, not a real IPFS node. The default is a local encrypted content-addressed vault.
3. **The document chat cannot be proven non-hallucinating when an LLM is enabled** - see `ENHANCEMENTS.md`; the offline engine cannot invent text but is lexical (misses paraphrases, refuses rather than guesses, 18/22 recall on the fully held-out round). **AI forgery screening is a heuristic prototype** (metadata, revision history, error-level analysis). It cannot reliably detect a skilful forged signature or seal; the benchmark regression set is synthetic and **not an accuracy measurement**. The offline assistant is extractive/glossary-based; the LLM path (`ANTHROPIC_API_KEY`) was not exercised in testing. Tamil/Hindi output is glossary-based, not machine translation, and needs expert review.
4. **Signatures are custodial and not a legal e-Sign.** The server holds each user's signing key; this proves which account signed, not a CCA-licensed identity. No RFC 3161 timestamping.
5. **Keys live in files** (`master.key`, `signing.pem`, per-user keys sealed under the master key). Production should use an HSM/KMS. Run behind HTTPS and a reverse proxy; the rate limiter is per-process and is not a substitute for a WAF.
6. **Passkeys** were verified end-to-end with Chromium's virtual authenticator, not a physical fingerprint reader; they require HTTPS or localhost.
7. **SQLite only** (WAL); PostgreSQL was not tried. Docker/compose files were not built or run.
8. **Usability** has not been measured with real users — the SUS tooling exists, the data does not.
9. Not legal advice; adoption by authorities needs their approval (report §4.8). The report's abstract describes AI and IPFS as implemented while §7.8 lists them as future work — reconcile the wording before submission.


### 8.x Administrator separation
`routes_admin_login.py` is the only code path that mints `admin`-kind tokens. `auth.current_user` accepts `admin` then `session` kinds; `login_required` demands the admin kind for admin accounts (unless an API key is used). `routes_auth._session` refuses admin accounts on every other sign-in route. Challenge kinds (`aotp`, `aenroll`) are not interchangeable with `otp`. Limits: stateless tokens (expiry, not revocation); no admin passkeys.
