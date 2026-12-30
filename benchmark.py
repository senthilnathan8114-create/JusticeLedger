"""Measure the prototype on THIS machine and write docs/BENCHMARK_RESULTS.md.   python benchmark.py [--docs 40]
What it is: in-process timings (Flask test client, no network/TLS), SQLite on local disk, PoW difficulty 3.
What it is NOT: a load test, a production-capacity claim, or a forgery-detection ACCURACY claim - the forgery section is a
small synthetic regression set that checks the heuristics still fire; real-world accuracy needs real court documents."""
import argparse, io, pathlib, platform, statistics as st, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tests"))
from conftest import make_network, make_pdf, make_edited_pdf
from app import create_app


def ms(xs): return f"{st.median(xs):.1f} ms (p95 {sorted(xs)[max(0, int(len(xs) * .95) - 1)]:.1f})"


def timed(fn, n):
    out = []
    for i in range(n):
        t = time.perf_counter(); r = fn(i); out.append((time.perf_counter() - t) * 1000)
        code = getattr(r, "status_code", r)
        assert not isinstance(code, int) or code < 400, f"benchmarked call failed with HTTP {code} - timings would be meaningless"
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--docs", type=int, default=40); a = ap.parse_args()
    N, rows = a.docs, []
    app = create_app(pathlib.Path(tempfile.mkdtemp())); c = app.test_client()
    tok = c.post("/api/auth/register", json={"username": "bench_admin", "full_name": "Bench", "password": "Bench@1234"}).json["token"]
    H = {"Authorization": "Bearer " + tok}
    c.put("/api/settings", headers=H, json={"rate_limit_per_min": 10000, "api_rate_limit_per_min": 10000, "heavy_rate_limit_per_min": 10000})      # the limiter would otherwise throttle the loop
    texts = [f"Agreement {i}: the plaintiff and defendant dispute the sale of plot {i}; the vendor shall pay {i * 100} rupees as compensation. "
             f"Court jurisdiction applies. Hearing adjourned. {'property land deed title ' * (i % 5)}" for i in range(N)]
    pdfs = [make_pdf(t) for t in texts]
    up = timed(lambda i: c.post("/api/documents", headers=H, data={"file": (io.BytesIO(pdfs[i]), f"d{i}.pdf"), "title": f"Doc {i}"}, content_type="multipart/form-data").status_code, N)
    rows.append(("Upload (screen + encrypt + 2 signatures + mine block + Merkle content root)", ms(up), f"{N} docs, single node"))
    ver = timed(lambda i: c.get(f"/api/verify/DOC-{i % N + 1:03d}", headers=H), N)
    rows.append(("Public verification of one document", ms(ver), "recompute hash + chain lookup + signatures"))
    vu = timed(lambda i: c.post("/api/verify/upload", data={"file": (io.BytesIO(pdfs[i % N]), "x.pdf")}, content_type="multipart/form-data"), N)
    rows.append(("Verify by uploading the file you hold", ms(vu), ""))
    pk = timed(lambda i: c.get(f"/api/documents/{i % N + 1}/proof", headers=H), min(N, 20))
    rows.append(("Build portable proof package", ms(pk), ""))
    sr = timed(lambda i: c.get("/api/search?q=property+dispute+compensation", headers=H), 10)
    rows.append((f"Concept search over {N} sealed documents (decrypt + rank in memory)", ms(sr), "cost grows with corpus size (every query decrypts and ranks all visible texts); not measured beyond this size"))
    t = time.perf_counter(); r = c.get("/api/chain/validate", headers=H).json; vt = (time.perf_counter() - t) * 1000
    rows.append((f"Full chain validation at height {r.get('height', '?')}", f"{vt:.0f} ms", "re-checks every block (hash, PoW, signature) so cost grows with height; only one height measured here"))

    import tempfile as tf
    net = make_network(pathlib.Path(tf.mkdtemp()), names=("A", "B", "C")); A = net["A"]
    rp = timed(lambda i: A.api.upload(A.admin, make_pdf(f"replicated deed {i} the plaintiff and the defendant"), title=f"R{i}"), 10)
    rows.append(("Upload with synchronous replication to 2 peers (in-process transport)", ms(rp), "real WAN latency is NOT included"))
    t = time.perf_counter(); A.api.get(A.admin, "/api/node/audit"); rows.append(("Peer audit (3 nodes)", f"{(time.perf_counter() - t) * 1000:.0f} ms", ""))

    # synthetic forgery regression set
    clean = [make_pdf(f"Order {i}: the court directs the defendant to pay. Hearing next date.") for i in range(10)]
    edited = [make_edited_pdf() for _ in range(10)]
    fapp = create_app(pathlib.Path(tempfile.mkdtemp())); fc = fapp.test_client()
    ft = fc.post("/api/auth/register", json={"username": "forgery_set", "full_name": "F", "password": "Bench@1234"}).json["token"]
    FH = {"Authorization": "Bearer " + ft}
    def screen(b, i):
        r = fc.post("/api/documents", headers=FH, data={"file": (io.BytesIO(b), f"f{i}.pdf"), "title": "t"}, content_type="multipart/form-data")
        return r.json.get("screening", {}).get("verdict")
    cv = [screen(b, i) for i, b in enumerate(clean)]
    from app import ai
    ev = [ai.screen_document(b, "e.pdf", "application/pdf")["verdict"] for b in edited]
    fr = sum(v == "authentic" for v in cv)
    fl = sum(v != "authentic" for v in ev)

    out = ["# Benchmark results (measured by benchmark.py)", "",
           f"Machine: {platform.platform()} · Python {platform.python_version()} · {time.strftime('%Y-%m-%d')} · PoW difficulty 3 · SQLite",
           "", "Timings are in-process (no network, TLS or browser). They show relative cost and where the time goes; they are **not** a capacity or SLA claim.", "",
           "| Operation | Median (p95) | Note |", "|---|---|---|"] + [f"| {n} | {t} | {x} |" for n, t, x in rows]
    out += ["", "## Forgery-screening regression set (synthetic)", "",
            f"- {fr}/{len(clean)} freshly generated clean PDFs were screened as `authentic`.",
            f"- {fl}/{len(edited)} PDFs given a genuine incremental update + image-editor producer string were flagged (`suspicious`/`rejected`).",
            "", "**This is not an accuracy figure.** The screener is a rule-based heuristic (revision sections, producer strings, date mismatch, image error-level). "
            "Both sets are synthetic and produced by the same author as the rules, so they only prove the rules still fire. A skilled forger who regenerates a clean PDF "
            "will pass screening - the cryptographic hash/signature layers, not the heuristic, are what catch later alteration. Real accuracy needs a labelled set of real court documents."]
    p = pathlib.Path(__file__).parent / "docs" / "BENCHMARK_RESULTS.md"; p.write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
