"""Regional-language support for the legal assistant: Tamil (ta) and Hindi (hi).

Scope and honesty: this is a curated glossary of common legal terms with plain-language explanations written in each
language, used offline. It lets the assistant (a) explain English terms found in a document in Tamil/Hindi,
(b) recognise Tamil/Hindi legal words in a document or question, and (c) answer in the chosen language when an LLM
is configured. It is NOT machine translation of whole documents. The wording should be reviewed by a qualified
legal translator before real-world use."""
import re

LANGS = {"en": "English", "ta": "தமிழ் (Tamil)", "hi": "हिन्दी (Hindi)"}
LANG_NAMES = {"ta": "Tamil", "hi": "Hindi", "en": "English"}

DISCLAIMER = {
    "en": "AI output is advisory assistance, not legal advice or a legal decision.",
    "ta": "AI வெளியீடு உதவிக்காக மட்டுமே; இது சட்ட ஆலோசனை அல்லது சட்ட முடிவு அல்ல.",
    "hi": "एआई का उत्तर केवल सहायता के लिए है; यह कानूनी सलाह या कानूनी निर्णय नहीं है।",
}
NO_TERMS = {"en": "No glossary terms found.", "ta": "அகராதியில் உள்ள சட்டச் சொற்கள் எதுவும் கிடைக்கவில்லை.", "hi": "शब्दावली का कोई कानूनी शब्द नहीं मिला।"}
KEY_TERMS = {"en": "Key legal terms", "ta": "முக்கிய சட்டச் சொற்கள்", "hi": "मुख्य कानूनी शब्द"}
NOT_FOUND = {"en": "I could not find a passage in this document that answers that question.",
             "ta": "இந்த கேள்விக்கான பதில் இந்த ஆவணத்தில் கிடைக்கவில்லை.", "hi": "इस प्रश्न का उत्तर इस दस्तावेज़ में नहीं मिला।"}
PASSAGES = {"en": "Most relevant passages: ", "ta": "மிகவும் தொடர்புடைய பகுதிகள்: ", "hi": "सबसे प्रासंगिक अंश: "}

# english term -> {lang: (native name, explanation in that language)}
TERMS = {
    "affidavit": {"ta": ("உறுதிமொழிப் பத்திரம்", "உண்மை என்று சத்தியம் செய்து எழுத்துப்பூர்வமாக அளிக்கும் வாக்குமூலம்; நீதிமன்றத்தில் ஆதாரமாகப் பயன்படுத்தப்படும்."),
                  "hi": ("शपथपत्र", "सत्य होने की शपथ लेकर लिखित रूप में दिया गया बयान, जिसे अदालत में साक्ष्य के रूप में उपयोग किया जाता है।")},
    "plaintiff": {"ta": ("வாதி", "உரிமையியல் வழக்கைத் தொடங்கி நீதிமன்றத்தில் புகார் தாக்கல் செய்பவர்."),
                  "hi": ("वादी", "दीवानी मुकदमा शुरू करने वाला पक्ष, जो अदालत में दावा दायर करता है।")},
    "defendant": {"ta": ("பிரதிவாதி", "யாருக்கு எதிராக வழக்கு தொடரப்பட்டதோ அந்த நபர் அல்லது தரப்பு."),
                  "hi": ("प्रतिवादी", "वह व्यक्ति या पक्ष जिसके विरुद्ध मुकदमा दायर किया गया है।")},
    "petitioner": {"ta": ("மனுதாரர்", "நிவாரணம் கோரி நீதிமன்றத்தில் மனு தாக்கல் செய்பவர்."),
                   "hi": ("याचिकाकर्ता", "जो अदालत में राहत की मांग करते हुए याचिका दायर करता है।")},
    "respondent": {"ta": ("எதிர்மனுதாரர்", "மனு அல்லது மேல்முறையீட்டுக்குப் பதிலளிக்க வேண்டிய தரப்பு."),
                   "hi": ("प्रत्यर्थी", "वह पक्ष जिसे याचिका या अपील का उत्तर देना होता है।")},
    "injunction": {"ta": ("தடை உத்தரவு", "ஒரு குறிப்பிட்ட செயலைச் செய்ய அல்லது செய்யாமல் இருக்க நீதிமன்றம் பிறப்பிக்கும் உத்தரவு."),
                   "hi": ("निषेधाज्ञा", "अदालत का आदेश जो किसी को कोई कार्य करने या न करने का निर्देश देता है।")},
    "indemnity": {"ta": ("இழப்பீட்டு உறுதிமொழி", "ஏற்படும் இழப்பு அல்லது சேதத்திற்கு ஈடுசெய்வதாக அளிக்கும் வாக்குறுதி."),
                  "hi": ("क्षतिपूर्ति", "होने वाली हानि या नुकसान की भरपाई करने का वचन।")},
    "jurisdiction": {"ta": ("அதிகார வரம்பு", "ஒரு வழக்கை விசாரிக்க நீதிமன்றத்துக்கு உள்ள அதிகாரம்."),
                     "hi": ("क्षेत्राधिकार", "किसी मामले की सुनवाई करने का अदालत का अधिकार।")},
    "bail": {"ta": ("ஜாமீன்", "வழக்கு விசாரணை முடியும் வரை குற்றம் சாட்டப்பட்டவரை விடுவிக்க நீதிமன்றத்தில் அளிக்கப்படும் உத்தரவாதம்."),
             "hi": ("जमानत", "मुकदमे के दौरान अभियुक्त की रिहाई के लिए अदालत में दी जाने वाली गारंटी।")},
    "summons": {"ta": ("சம்மன்", "நீதிமன்றத்தில் ஆஜராகுமாறு அல்லது பதிலளிக்குமாறு வழங்கப்படும் அதிகாரப்பூர்வ அறிவிப்பு."),
                "hi": ("सम्मन", "अदालत में उपस्थित होने या जवाब देने के लिए जारी आधिकारिक सूचना।")},
    "warrant": {"ta": ("வாரண்ட்", "கைது செய்ய அல்லது சோதனை நடத்தக் காவல்துறைக்கு அதிகாரம் அளிக்கும் நீதிமன்ற உத்தரவு."),
                "hi": ("वारंट", "अदालत का आदेश जो पुलिस को गिरफ्तारी या तलाशी का अधिकार देता है।")},
    "liability": {"ta": ("சட்டப் பொறுப்பு", "ஏற்பட்ட தீங்கு, இழப்பு அல்லது கடனுக்குச் சட்டப்படி ஏற்க வேண்டிய பொறுப்பு."),
                  "hi": ("दायित्व", "हानि, नुकसान या ऋण के लिए कानूनी रूप से जिम्मेदार होना।")},
    "adjournment": {"ta": ("ஒத்திவைப்பு", "விசாரணையை வேறொரு தேதிக்குத் தள்ளி வைப்பது."),
                    "hi": ("स्थगन", "सुनवाई को किसी अगली तारीख तक टाल देना।")},
    "stay": {"ta": ("நிறுத்தி வைப்பு உத்தரவு", "ஒரு வழக்கு நடவடிக்கை அல்லது தீர்ப்பின் அமலாக்கத்தைத் தற்காலிகமாக நிறுத்தும் உத்தரவு."),
             "hi": ("रोक आदेश", "अदालत का आदेश जो किसी कार्यवाही या फैसले के अमल को अस्थायी रूप से रोक देता है।")},
    "perjury": {"ta": ("பொய் சாட்சியம்", "சத்தியப் பிரமாணத்தின் கீழ் வேண்டுமென்றே பொய் கூறுவது."),
                "hi": ("झूठी गवाही", "शपथ लेकर जानबूझकर झूठ बोलना।")},
    "decree": {"ta": ("தீர்ப்பாணை", "உரிமையியல் வழக்கில் நீதிமன்றம் வழங்கும் இறுதி முடிவு."),
               "hi": ("डिक्री", "दीवानी मामले में अदालत का औपचारिक अंतिम निर्णय।")},
    "evidence": {"ta": ("ஆதாரம்", "ஒரு உண்மையை நிரூபிக்க நீதிமன்றத்தில் சமர்ப்பிக்கப்படும் ஆவணம் அல்லது சாட்சியம்."),
                 "hi": ("साक्ष्य", "किसी तथ्य को सिद्ध करने के लिए अदालत में प्रस्तुत दस्तावेज़ या गवाही।")},
    "contract": {"ta": ("ஒப்பந்தம்", "இரு தரப்புகளுக்கிடையே சட்டப்படி நிறைவேற்றக்கூடிய உடன்படிக்கை."),
                 "hi": ("अनुबंध", "दो पक्षों के बीच कानूनी रूप से लागू होने योग्य समझौता।")},
}

# every native spelling -> english term (longest first so 'தடை உத்தரவு' wins over shorter overlaps)
_NATIVE = sorted(((nat, en) for en, d in TERMS.items() for (nat, _) in d.values()), key=lambda x: -len(x[0]))


def native(term, lang):
    return TERMS.get(term, {}).get(lang)


def terms_in(text: str) -> list:
    """English term keys present in `text`, whether written in English or as a Tamil/Hindi legal word.
    Native words are matched as substrings because both languages inflect by adding suffixes."""
    low, found = (text or "").lower(), []
    for en in TERMS:
        if re.search(r"\b" + re.escape(en) + r"\b", low):
            found.append(en)
    for nat, en in _NATIVE:
        if nat in text and en not in found:
            found.append(en)
    return found


# Unicode-aware word pattern: \w alone drops Tamil/Devanagari vowel signs (combining marks), splitting words wrongly.
INDIC = "ऀ-ॿ஀-௿"
WORD_RE = re.compile(rf"(?:[^\W\d_]|[{INDIC}])(?:[^\W\d_]|[{INDIC}]|['-])+")
