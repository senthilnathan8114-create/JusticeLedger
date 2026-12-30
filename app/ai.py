"""Phase 8 - AI layer.

1. Document screening (AI Document Intelligence): forensic heuristics run BEFORE storage. This is a prototype
   risk-scorer (metadata, incremental-update and error-level-analysis signals), NOT a certified forensic tool.
   It returns findings and a match level; the threshold for rejection is an admin setting.
2. Legal assistant: extractive summariser, legal-term glossary and keyword Q&A that work offline. If
   ANTHROPIC_API_KEY is set, summaries/answers are produced by a Claude model instead. Output is advisory only.
"""
import io, json, math, re, urllib.request, zipfile
from collections import Counter
from . import legal_i18n as i18n

EDITORS = ("photoshop", "gimp", "paint.net", "canva", "ilovepdf", "smallpdf", "sejda", "pdfescape", "pixlr",
           "lightroom", "snapseed", "picsart", "foxit phantom", "pdf-xchange editor", "nitro")


# ---------------------------------------------------------------- text extraction
MAX_PDF_PAGES, MAX_DOCX_XML = 300, 30 * 1024 * 1024


def extract_text(data: bytes, filename: str = "", mime: str = "") -> str:
    name = (filename or "").lower()
    try:
        if name.endswith(".pdf") or mime == "application/pdf" or data[:5] == b"%PDF-":
            from pypdf import PdfReader
            pages = PdfReader(io.BytesIO(data)).pages
            return "\n".join((pages[i].extract_text() or "") for i in range(min(len(pages), MAX_PDF_PAGES)))      # bounded: hostile PDFs
        if name.endswith(".docx"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if z.getinfo("word/document.xml").file_size > MAX_DOCX_XML:       # decompression-bomb guard
                    return ""
                xml = z.read("word/document.xml").decode("utf8", "ignore")
            return re.sub(r"<[^>]+>", " ", xml.replace("</w:p>", "\n"))
        if name.endswith((".txt", ".md", ".csv")) or mime.startswith("text/"):
            return data.decode("utf8", "ignore")
    except Exception:
        return ""
    return ""


# ---------------------------------------------------------------- forgery screening
def screen_document(data: bytes, filename: str = "", mime: str = "", reject_threshold: int = 60) -> dict:
    risk, findings = 0, []

    def add(points, msg):
        nonlocal risk
        risk += points
        findings.append({"points": points, "finding": msg})

    name = (filename or "").lower()
    if not data:
        add(100, "Empty file")
    elif data[:5] == b"%PDF-" or name.endswith(".pdf"):
        _screen_pdf(data, add, findings)
    elif data[:2] == b"\xff\xd8" or data[:8] == b"\x89PNG\r\n\x1a\n" or name.endswith((".jpg", ".jpeg", ".png")):
        _screen_image(data, add, findings)
    else:
        findings.append({"points": 0, "finding": "No forensic signals available for this file type (text/office files are hashed but not forensically scored)"})
    risk = max(0, min(100, risk))
    verdict = "rejected" if risk >= reject_threshold else ("suspicious" if risk >= 30 else "authentic")
    if not findings:
        findings.append({"points": 0, "finding": "No tampering indicators found"})
    return {"risk": risk, "match_level": 100 - risk, "verdict": verdict, "findings": findings,
            "engine": "heuristic-forensics-v1 (prototype)"}


def _screen_pdf(data, add, findings):
    eofs = data.count(b"%%EOF")
    if eofs > 1:
        add(25, f"PDF has {eofs} revision sections (incremental updates) - content was edited after first save")
    try:
        from pypdf import PdfReader
        r = PdfReader(io.BytesIO(data))
        meta = r.metadata or {}
        blob = " ".join(str(meta.get(k, "")) for k in ("/Producer", "/Creator")).lower()
        for ed in EDITORS:
            if ed in blob:
                add(30, f"Produced/edited with '{ed}' (image/PDF editing software)")
                break
        c, m = str(meta.get("/CreationDate", "")), str(meta.get("/ModDate", ""))
        if c and m and c[:16] != m[:16]:
            add(15, "Modification date differs from creation date")
        if not any((p.extract_text() or "").strip() for p in r.pages[:5]):
            findings.append({"points": 0, "finding": "No text layer (scanned image PDF) - text-level checks skipped"})
    except Exception:
        add(20, "PDF structure could not be parsed cleanly (malformed or deliberately corrupted)")


def _screen_image(data, add, findings):
    try:
        from PIL import Image, ImageChops
        im = Image.open(io.BytesIO(data))
        exif = getattr(im, "getexif", lambda: {})()
        sw = str(exif.get(305, "")).lower()  # EXIF Software tag
        for ed in EDITORS:
            if ed in sw:
                add(35, f"EXIF Software tag shows '{ed}'")
                break
        if im.format == "JPEG":  # error-level analysis
            rgb = im.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, "JPEG", quality=90)
            diff = ImageChops.difference(rgb, Image.open(io.BytesIO(buf.getvalue())).convert("RGB")).convert("L")
            w, h = diff.size
            bs, vals = 32, []
            px = diff.load()
            for by in range(0, h - bs + 1, bs):
                for bx in range(0, w - bs + 1, bs):
                    vals.append(sum(px[x, y] for y in range(by, by + bs, 4) for x in range(bx, bx + bs, 4)))
            if len(vals) >= 16:
                mean = sum(vals) / len(vals)
                if mean > 0:
                    sd = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals))
                    cv = sd / mean
                    if cv > 1.6:
                        add(30, f"Error-level analysis shows strongly inconsistent compression regions (cv={cv:.2f}) - possible spliced/edited area")
                    elif cv > 1.1:
                        add(12, f"Error-level analysis shows mildly inconsistent compression (cv={cv:.2f})")
    except Exception:
        add(20, "Image could not be decoded cleanly")


# ---------------------------------------------------------------- legal assistant
GLOSSARY = {
    "affidavit": "A written statement of facts sworn or affirmed to be true, used as evidence.",
    "plaintiff": "The person or party who starts a civil case by filing a complaint.",
    "defendant": "The person or party against whom a case is filed.",
    "petitioner": "The party who files a petition asking the court for a ruling or relief.",
    "respondent": "The party who must answer a petition or appeal.",
    "injunction": "A court order requiring someone to do, or stop doing, a specific act.",
    "indemnity": "A promise to compensate someone for loss or damage they suffer.",
    "jurisdiction": "The authority of a court to hear a case, based on place, subject or parties.",
    "bail": "Money or security given to a court so an accused person can be released until trial.",
    "summons": "An official notice requiring a person to appear in court or answer a claim.",
    "warrant": "A court order authorising police to arrest a person or search a place.",
    "writ": "A formal written order issued by a court.",
    "tort": "A civil wrong (not a breach of contract) that causes harm, giving a right to compensation.",
    "liability": "Legal responsibility for harm, loss or a debt.",
    "lien": "A legal claim over property as security for a debt.",
    "stay": "A court order that pauses a legal proceeding or the enforcement of a judgment.",
    "ex parte": "A proceeding or order made with only one party present or heard.",
    "prima facie": "Latin: at first sight - enough evidence to be accepted unless disproved.",
    "sub judice": "Latin: under judicial consideration - a matter currently before a court.",
    "decree": "The formal final decision of a court in a civil case.",
    "adjournment": "Postponement of a hearing to a later date.",
    "cognizable": "An offence for which police may arrest without a warrant and start investigation.",
    "perjury": "Deliberately lying under oath.",
    "novation": "Replacing one party or obligation in a contract with a new one by agreement of all parties.",
    "force majeure": "A contract clause excusing performance when extraordinary events outside control occur.",
    "arbitration": "Resolving a dispute by a private neutral decision-maker instead of a court.",
    "specific performance": "A court order forcing a party to perform what a contract required.",
    "lis pendens": "Latin: notice that a lawsuit is pending over a particular property.",
    "bona fide": "Latin: in good faith, genuine.",
    "mens rea": "Latin: the guilty mind - intention or knowledge of wrongdoing needed for many crimes.",
}
STOP = set("a an the and or of to in on for with by at from as is are was were be been this that these those it its "
           "which who whom shall may will would should can could not no any all such than then there their his her".split())


def _sentences(text):
    text = re.sub(r"\s+", " ", text)
    return [s.strip() for s in re.split(r"(?<=[.!?;\u0964])\s+(?=[A-Z0-9(\u0900-\u097f\u0b80-\u0bff])", text) if len(s.strip()) > 25]


def _words(s):
    return [w for w in i18n.WORD_RE.findall(s.lower()) if w not in STOP and len(w) > 2]


def summarize_local(text, n=5):
    sents = _sentences(text)
    if not sents:
        return "No readable text could be extracted from this document."
    freq = Counter(w for s in sents for w in _words(s))
    scored = [(sum(freq[w] for w in _words(s)) / (len(_words(s)) ** 0.6 + 1), i) for i, s in enumerate(sents)]
    top = sorted(sorted(scored, reverse=True)[:n], key=lambda t: t[1])
    return " ".join(sents[i] for _, i in top)


def explain_terms(text):
    low = text.lower()
    return [{"term": t, "meaning": m} for t, m in GLOSSARY.items() if re.search(r"\b" + re.escape(t) + r"\b", low)]


def answer_local(question, text):
    hits = [{"term": t, "meaning": GLOSSARY[t]} for t in i18n.terms_in(question) if t in GLOSSARY]
    qw = set(_words(question))
    sents = _sentences(text)
    ranked = sorted(((len(qw & set(_words(s))), i) for i, s in enumerate(sents)), reverse=True)
    best = [sents[i] for sc, i in ranked[:3] if sc > 0]
    if best:
        ans = "Most relevant passages: " + " ".join(best)
    elif hits:
        ans = " ".join(f"{h['term'].title()}: {h['meaning']}" for h in hits)
    else:
        ans = "I could not find a passage in this document that answers that question."
    return ans, hits


def _llm(cfg, system, user):
    body = json.dumps({"model": cfg.LLM_MODEL, "max_tokens": 700, "temperature": 0, "system": system,
                       "messages": [{"role": "user", "content": user}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, headers={
        "x-api-key": cfg.LLM_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=40) as r:   # nosec B310 - fixed https URL
        return json.loads(r.read())["content"][0]["text"]


SYS = ("You are a legal-document assistant for non-specialists. Use plain language, rely only on the provided "
       "document text, say when the text does not contain the answer, and never give legal advice.")


def _terms(text, lang):
    """Glossary entries for terms found in `text` (English or Tamil/Hindi spelling), explained in `lang`."""
    out = []
    for en in i18n.terms_in(text):
        nat = i18n.native(en, lang) if lang != "en" else None
        out.append({"term": en, "native": nat[0] if nat else None, "meaning": nat[1] if nat else GLOSSARY.get(en, "")})
    return [t for t in out if t["meaning"]]


def _fmt(t):
    return f"{t['native']} ({t['term']}): {t['meaning']}" if t["native"] else f"{t['term'].title()}: {t['meaning']}"


def assist(cfg, action, text, question="", lang="en", history=None):
    lang = lang if lang in i18n.LANGS else "en"
    if action == "ask":                      # grounded Q&A: retrieval + verbatim citations + verification (see grounded.py)
        from . import grounded
        out = grounded.answer(cfg, text, question, lang, history)
        engine = {"extractive": "local-extractive (verbatim passages)", "llm-verified": "llm:" + cfg.LLM_MODEL + " (output verified against the document)"}.get(
            out["mode"], "local-extractive (AI answer rejected by verification)")
        return {**out, "engine": engine, "disclaimer": i18n.DISCLAIMER[lang]}
    text = text[:24000]
    engine = "local-extractive"
    disc = i18n.DISCLAIMER[lang]
    try:
        if cfg.LLM_API_KEY and text.strip():
            from . import grounded
            sys_prompt = SYS + (f" Respond in {i18n.LANG_NAMES[lang]}." if lang != "en" else "")
            prompt = ("Summarise this legal document in under 150 words. Use only facts stated in it.\n\n" if action == "summarize"
                      else "List the legal terms in this document and explain each simply. Use only the document.\n\n") + text
            out = _llm(cfg, sys_prompt, prompt)
            bad = grounded.verify_free_text(out, text, "", lang)
            if not bad:
                return {"engine": "llm:" + cfg.LLM_MODEL + " (numbers/wording checked against the document)", "lang": lang, "result": out, "disclaimer": disc}
            engine = "local-extractive (AI output rejected: " + "; ".join(bad) + ")"
    except Exception as e:  # network/API failure -> fall back to local engine
        engine = f"local-extractive (LLM unavailable: {type(e).__name__})"
    if action == "summarize":
        res = summarize_local(text)
        terms = _terms(text, lang)
        if terms and lang != "en":
            res += f"\n\n{i18n.KEY_TERMS[lang]}:\n" + "\n".join(_fmt(t) for t in terms)
        return {"engine": engine, "lang": lang, "terms": terms, "result": res, "disclaimer": disc}
    terms = _terms(text, lang)
    return {"engine": engine, "lang": lang, "terms": terms, "result": "\n".join(_fmt(t) for t in terms) or i18n.NO_TERMS[lang], "disclaimer": disc}
