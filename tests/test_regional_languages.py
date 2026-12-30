from conftest import make_pdf
from app import legal_i18n as L

HINDI = ("वादी ने प्रतिवादी के विरुद्ध पचास हजार रुपये की क्षतिपूर्ति का दावा दायर किया है।\n"
         "याचिकाकर्ता जमानत की मांग करता है और अदालत ने सुनवाई का स्थगन स्वीकार किया।\n"
         "यह शपथपत्र सत्य है और साक्ष्य के रूप में प्रस्तुत किया जाता है।\n")
TAMIL = ("வாதியின் மனுவை நீதிமன்றம் ஏற்றது. பிரதிவாதிக்கு எதிராக தடை உத்தரவு பிறப்பிக்கப்பட்டது.\n"
         "மனுதாரர் ஜாமீன் கோரி விண்ணப்பித்தார். விசாரணை ஒத்திவைப்பு செய்யப்பட்டது.\n")


def up_txt(api, text, name, title):
    r = api.post("advocate", "/api/documents", data={"file": (__import__("io").BytesIO(text.encode()), name), "title": title}, content_type="multipart/form-data")
    assert r.status_code == 201, r.json
    return r.json


def ask(api, did, action, lang, q=""):
    r = api.post("advocate", "/api/ai/assistant", json={"doc_id": did, "action": action, "lang": lang, "question": q})
    assert r.status_code == 200, r.json
    return r.json


def test_native_words_are_recognised_even_with_suffixes():
    assert "plaintiff" in L.terms_in("வாதியின் மனு")            # Tamil adds suffixes: வாதி + யின்
    assert {"bail", "petitioner"} <= set(L.terms_in("याचिकाकर्ता जमानत मांगता है"))
    assert set(L.terms_in("The Defendant shall pay indemnity.")) == {"defendant", "indemnity"}
    assert L.terms_in("nothing legal in this sentence") == []


def test_every_glossary_entry_is_complete_in_both_languages():
    for en, d in L.TERMS.items():
        assert set(d) == {"ta", "hi"}, en
        for lang, (name, meaning) in d.items():
            assert name.strip() and len(meaning) > 15, (en, lang)
    assert set(L.DISCLAIMER) == set(L.LANGS) == set(L.NO_TERMS) == set(L.KEY_TERMS) == set(L.NOT_FOUND) == set(L.PASSAGES)


def test_explain_hindi_document_in_hindi(api):
    up_txt(api, HINDI, "x.txt", "हिंदी याचिका")
    r = ask(api, 1, "explain", "hi")
    assert {"plaintiff", "defendant", "indemnity", "bail", "petitioner", "affidavit", "evidence"} <= {t["term"] for t in r["terms"]}
    assert "वादी (plaintiff)" in r["result"]
    assert "कानूनी सलाह" in r["disclaimer"]
    assert r["lang"] == "hi"


def test_explain_english_document_in_tamil(api):
    api.upload("advocate", make_pdf())
    r = ask(api, 1, "explain", "ta")
    txt = r["result"]
    assert "பிரதிவாதி (defendant)" in txt and "அதிகார வரம்பு (jurisdiction)" in txt
    assert "சட்ட ஆலோசனை" in r["disclaimer"]


def test_ask_in_tamil_about_a_term_the_document_never_mentions(api):
    api.upload("advocate", make_pdf())
    r = ask(api, 1, "ask", "ta", "ஜாமீன் என்றால் என்ன?")
    assert "ஜாமீன் (bail)" in r["result"] and "உத்தரவாதம்" in r["result"]


def test_ask_in_hindi_finds_passage_in_hindi_document(api):
    up_txt(api, HINDI, "x.txt", "हिंदी याचिका")
    r = ask(api, 1, "ask", "hi", "क्षतिपूर्ति कितनी मांगी गई है?")
    assert "पचास हजार" in r["result"] and r["result"].startswith("क्षतिपूर्ति (indemnity)")


def test_tamil_sentences_and_words_not_mangled(api):
    up_txt(api, TAMIL, "t.txt", "தமிழ் மனு")
    s = ask(api, 1, "summarize", "ta")
    assert "நீதிமன்றம்" in s["result"] and "முக்கிய சட்டச் சொற்கள்" in s["result"]       # whole words survive; key-term list in Tamil
    assert any(t["term"] == "injunction" for t in s["terms"])


def test_unknown_language_and_default_english(api):
    api.upload("advocate", make_pdf())
    assert api.post("advocate", "/api/ai/assistant", json={"doc_id": 1, "action": "summarize", "lang": "fr"}).status_code == 400
    r = ask(api, 1, "explain", "en")
    assert r["lang"] == "en" and "Plaintiff:" in r["result"]


def test_search_in_hindi_and_tamil(api):
    up_txt(api, HINDI, "x.txt", "हिंदी याचिका")
    up_txt(api, TAMIL, "t.txt", "தமிழ் மனு")
    api.upload("advocate", make_pdf(), title="English agreement")
    h = api.get("advocate", "/api/search?q=जमानत").json["results"]
    assert h and h[0]["ref"] == "DOC-001"
    t = api.get("advocate", "/api/search?q=தடை உத்தரவு").json["results"]
    assert t and t[0]["ref"] == "DOC-002"
    e = api.get("advocate", "/api/search?q=வாதி").json["results"]                      # Tamil 'plaintiff' also reaches the English agreement
    assert "DOC-003" in {x["ref"] for x in e}
