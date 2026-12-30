# Benchmark results (measured by benchmark.py)

Machine: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39 · Python 3.13.18 · 2026-12-28 · PoW difficulty 3 · SQLite

Timings are in-process (no network, TLS or browser). They show relative cost and where the time goes; they are **not** a capacity or SLA claim.

| Operation | Median (p95) | Note |
|---|---|---|
| Upload (screen + encrypt + 2 signatures + mine block + Merkle content root) | 16.1 ms (p95 22.4) | 8 docs, single node |
| Public verification of one document | 2.6 ms (p95 2.7) | recompute hash + chain lookup + signatures |
| Verify by uploading the file you hold | 1.5 ms (p95 1.6) |  |
| Build portable proof package | 2.2 ms (p95 2.4) |  |
| Concept search over 8 sealed documents (decrypt + rank in memory) | 3.0 ms (p95 3.3) | cost grows with corpus size (every query decrypts and ranks all visible texts); not measured beyond this size |
| Full chain validation at height 9 | 2 ms | re-checks every block (hash, PoW, signature) so cost grows with height; only one height measured here |
| Upload with synchronous replication to 2 peers (in-process transport) | 27.5 ms (p95 42.5) | real WAN latency is NOT included |
| Peer audit (3 nodes) | 8 ms |  |

## Forgery-screening regression set (synthetic)

- 10/10 freshly generated clean PDFs were screened as `authentic`.
- 10/10 PDFs given a genuine incremental update + image-editor producer string were flagged (`suspicious`/`rejected`).

**This is not an accuracy figure.** The screener is a rule-based heuristic (revision sections, producer strings, date mismatch, image error-level). Both sets are synthetic and produced by the same author as the rules, so they only prove the rules still fire. A skilled forger who regenerates a clean PDF will pass screening - the cryptographic hash/signature layers, not the heuristic, are what catch later alteration. Real accuracy needs a labelled set of real court documents.
