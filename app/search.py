"""Semantic-style document search: TF-IDF cosine ranking plus a legal synonym/concept expansion.
Honest scope: this is lexical TF-IDF with curated concept expansion - not neural embeddings. It finds 'plot'/'land'/'deed'
for a query like 'property dispute' without any exact-word overlap. Text is held only in sealed (encrypted) form and is
decrypted in memory per query; results are limited to documents the caller may already view."""
import math, re
from collections import Counter
from . import legal_i18n as i18n

CONCEPTS = {
    "property": {"land", "plot", "house", "estate", "title", "deed", "sale", "vendor", "purchaser", "lease", "tenant"},
    "bail": {"surety", "custody", "release", "remand", "accused", "arrest"},
    "fraud": {"cheating", "forgery", "unauthorised", "unauthorized", "misrepresentation", "scam", "banking", "transfer"},
    "contract": {"agreement", "covenant", "breach", "indemnity", "obligation", "clause"},
    "divorce": {"marriage", "custody", "alimony", "maintenance", "spouse", "family"},
    "court": {"judge", "bench", "tribunal", "hearing", "jurisdiction"},
    "evidence": {"exhibit", "witness", "testimony", "proof", "affidavit", "record"},
    "dispute": {"conflict", "claim", "litigation", "petition", "suit", "plaintiff", "defendant"},
    "cyber": {"online", "electronic", "digital", "internet", "banking", "hacking", "phishing"},
    "money": {"rupees", "payment", "amount", "compensation", "damages", "pay", "indemnity"},
}
STOP = set("a an the and or of to in on for with by at from as is are was were be been this that these those it its which who whom shall may will would should can could not no any all such than then there their his her i we you he she they what when where how".split())
_REV = {}
for k, vs in CONCEPTS.items():
    for v in vs:
        _REV.setdefault(v, set()).add(k)


def tokens(text):
    return [w for w in re.findall(rf"[\w{i18n.INDIC}]+", (text or "").lower()) if w not in STOP and len(w) > 1]


def expand(qtokens):
    """term -> weight. Original words weight 1.0; concept relatives 0.5."""
    w = {t: 1.0 for t in qtokens}
    for t in qtokens:
        for rel in CONCEPTS.get(t, set()) | {x for c in _REV.get(t, set()) for x in CONCEPTS[c] | {c}}:
            w.setdefault(rel, 0.5)
    return w


def _snippet(text, terms, n=180):
    best, bs = "", -1
    for s in re.split(r"(?<=[.!?])\s+|\n+", text):
        sc = len(set(tokens(s)) & terms)
        if sc > bs and s.strip():
            best, bs = s.strip(), sc
    return (best[:n] + "…") if len(best) > n else best


def rank(query, corpus, limit=20):
    """corpus: list of (key, title, text). Returns [{key, score, snippet, matched}] best first."""
    qt = tokens(query) + [t for t in i18n.terms_in(query) if t not in tokens(query)]   # Tamil/Hindi legal words -> English concept
    if not qt or not corpus:
        return []
    qw = expand(qt)
    docs = []
    for key, title, text in corpus:
        toks = tokens(title) * 3 + tokens(text)
        docs.append((key, Counter(toks), len(toks) or 1, text or title))
    n = len(docs)
    df = Counter(t for _, c, _, _ in docs for t in c)
    idf = lambda t: math.log((n + 1) / (df.get(t, 0) + 1)) + 1
    qnorm = math.sqrt(sum((w * idf(t)) ** 2 for t, w in qw.items())) or 1
    out = []
    for key, c, ln, text in docs:
        dot = sum(qw[t] * idf(t) * (c[t] / ln) * idf(t) for t in qw if t in c)
        dnorm = math.sqrt(sum(((v / ln) * idf(t)) ** 2 for t, v in c.items())) or 1
        score = dot / (qnorm * dnorm)
        if score > 0:
            matched = sorted(t for t in qw if t in c)
            out.append({"key": key, "score": round(score, 4), "matched": matched[:8], "snippet": _snippet(text, set(matched))})
    return sorted(out, key=lambda r: -r["score"])[:limit]
