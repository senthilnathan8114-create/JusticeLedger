"""Evaluate the grounded assistant (offline engine) on hand-written legal documents.   python eval_assistant.py [--split dev|test|all] [--write]
Split: DEV documents were used while tuning thresholds/synonyms; TEST documents were written and then run ONCE afterwards.
Honest scope: small, self-authored, English only. It measures retrieval/refusal behaviour of the offline engine and the
catch-rate of the answer verifier on synthetic mutations. It is NOT evidence about a live LLM, and the numbers will be
different on real court documents (scans, OCR noise, long documents)."""
import argparse, pathlib, re, sys, types
from app import grounded, redaction

CFG = types.SimpleNamespace(LLM_API_KEY="", LLM_MODEL="none")

SALE = """SALE DEED
This Deed of Sale is made on 12/03/2024 between Ravi Kumar (the Vendor) and Meena Iyer (the Purchaser).
The Vendor is the absolute owner of Plot 42, Anna Nagar, Chennai, measuring 2400 square feet.
The Vendor sells the Plot to the Purchaser for a total consideration of Rs. 50,00,000.
The Purchaser has paid an advance of Rs. 5,00,000 on the date of this Deed and shall pay the balance within 60 days.
The Vendor shall deliver vacant possession within 30 days of registration.
The Vendor declares that the Plot is free from any lien, mortgage or court attachment.
The Vendor shall not sell or transfer the Plot to any other person after this date.
If the Purchaser fails to pay the balance within 60 days, the advance shall be forfeited.
Stamp duty and registration charges shall be borne by the Purchaser.
Any dispute shall be subject to the jurisdiction of the District Court, Chennai.
Signed in the presence of two witnesses, Karthik and Latha.
"""
BAIL = """IN THE HIGH COURT OF MADRAS
Criminal Original Petition No. 1234 of 2024.
The Petitioner, Arun Prakash, aged 34 years, is an accused in Crime No. 56 of 2024 registered at the Adyar Police Station.
The Petitioner was arrested on 05/02/2024 for alleged offences under Sections 420 and 406 of the Indian Penal Code.
The Petitioner has been in custody for 45 days and the investigation is complete.
The Petitioner is a permanent resident of Chennai and has no previous criminal record.
The Petitioner undertakes to appear before the court on every hearing date.
The Petitioner prays that this Court may release him on bail on such conditions as it deems fit.
The Respondent State opposes the petition and states that the amount involved is Rs. 12,00,000.
The Petitioner shall surrender his passport if bail is granted.
The matter is listed for hearing on 20/03/2024.
"""
RENT = """RENTAL AGREEMENT
This Agreement is made on 01/06/2024 between Suresh Babu (the Landlord) and Priya Nair (the Tenant).
The Landlord lets the flat at No. 7, Gandhi Street, Coimbatore to the Tenant for residential use only.
The tenancy shall be for 11 months commencing on 01/06/2024.
The Tenant shall pay monthly rent of Rs. 18,000 on or before the 5th day of each month.
The Tenant has paid a security deposit of Rs. 60,000, which is refundable at the end of the tenancy.
The Tenant shall not sublet the flat or any part of it without written consent of the Landlord.
The Tenant shall bear electricity and water charges.
Either party may terminate this Agreement by giving two months' notice in writing.
The Landlord shall carry out major repairs at his own cost.
This Agreement is governed by the laws of India and the courts at Coimbatore shall have jurisdiction.
"""
AFFIDAVIT = """AFFIDAVIT
I, Lakshmi Narayanan, son of Raman, aged 52 years, residing at 14, Lake View Road, Madurai, do hereby solemnly affirm and state as follows.
I am the owner of the shop bearing Door No. 9, Market Street, Madurai.
I let the shop to Mr. Imran Khan on a monthly rent of Rs. 25,000 from 01/01/2022.
The tenant has not paid rent for the last six months, amounting to Rs. 1,50,000.
I issued a notice demanding payment on 15/07/2023, which the tenant ignored.
The tenant has also damaged the shop shutter.
I have not filed any other suit regarding the same matter.
The contents of this affidavit are true to the best of my knowledge and belief.
Verified at Madurai on 10/08/2023.
"""
NOTICE = """LEGAL NOTICE
Date: 18/09/2024
To, Mr. Anand Sharma, Managing Director, Sunrise Builders Pvt. Ltd., Bengaluru.
Under instructions from my client Mrs. Deepa Rao, I hereby serve upon you the following notice.
My client booked Flat No. 304 in your project Sunrise Heights on 10/01/2022 and paid Rs. 8,00,000 as booking amount.
You promised to hand over possession on or before 31/12/2023.
You have failed to deliver possession till date despite repeated requests.
My client therefore demands refund of Rs. 8,00,000 along with interest at 12% per annum.
You are called upon to comply within 15 days of receipt of this notice.
Failing which my client shall initiate civil and criminal proceedings against you at your risk and cost.
Advocate Kavitha Menon, Bar Council No. TN/1234/2010.
"""
WILL = """LAST WILL AND TESTAMENT
I, Gopal Krishnan, aged 70 years, of Salem, being of sound mind, make this Will on 02/04/2023.
I revoke all earlier wills and codicils made by me.
I bequeath my house at 22, Temple Road, Salem to my son Vijay Krishnan.
I bequeath Rs. 10,00,000 from my savings account to my daughter Anitha Ravi.
I give my gold jewellery to my wife Savitri.
I appoint my brother Mohan Krishnan as the executor of this Will.
The executor shall pay all my debts and funeral expenses from my estate.
If my son Vijay Krishnan does not survive me, the house shall pass to his children equally.
Signed by me in the presence of two witnesses who have signed in my presence.
"""
# (document, split, [(question, gold substring that the cited lines must contain)], [questions the document cannot answer])
SETS = [
    ("sale deed", "dev", SALE, [
        ("When was the sale deed executed?", "12/03/2024"), ("Who is the purchaser?", "Meena Iyer"), ("Who is the buyer?", "Meena Iyer"),
        ("How large is the plot?", "2400 square feet"), ("What is the total price of the property?", "Rs. 50,00,000"),
        ("How much advance was paid?", "advance of Rs. 5,00,000"), ("Within how many days must the balance be paid?", "within 60 days"),
        ("What happens if the buyer does not pay the balance on time?", "advance shall be forfeited"), ("Who pays the stamp duty?", "borne by the Purchaser"),
        ("Which court decides disputes?", "District Court, Chennai"), ("Who were the witnesses?", "Karthik and Latha"), ("Is the plot mortgaged?", "free from any lien, mortgage")],
     ["What is the capital of France?", "What is the Vendor's date of birth?", "What interest rate applies on delayed payment?",
      "Does the deed mention a swimming pool on the plot?", "What is the Purchaser's occupation?", "Who is the Prime Minister of India?"]),
    ("bail petition", "dev", BAIL, [
        ("Who is the accused?", "Arun Prakash"), ("At which police station was the case registered?", "Adyar Police Station"), ("When was he arrested?", "05/02/2024"),
        ("Under which sections is he charged?", "Sections 420 and 406"), ("How long has he been in custody?", "45 days"), ("Does he have a criminal history?", "no previous criminal record"),
        ("What does the petitioner ask the court for?", "release him on bail"), ("What amount is involved in the case?", "Rs. 12,00,000"),
        ("What must he surrender if bail is granted?", "passport"), ("When is the next hearing?", "20/03/2024")],
     ["What was the final verdict?", "Which judge is hearing the case?", "What is the Petitioner's monthly salary?", "Who is the President of the United States?",
      "Did the witness turn hostile?"]),
    ("rental agreement", "test", RENT, [
        ("When was the agreement made?", "01/06/2024"), ("Who is the tenant?", "Priya Nair"), ("How much is the monthly rent?", "Rs. 18,000"),
        ("What is the security deposit?", "Rs. 60,000"), ("How long is the tenancy?", "11 months"), ("Can the tenant sublet the flat?", "shall not sublet"),
        ("Who pays the electricity bill?", "electricity and water charges"), ("What is the notice period for termination?", "two months"),
        ("Who is responsible for major repairs?", "Landlord shall carry out major repairs"), ("Which courts have jurisdiction?", "courts at Coimbatore"),
        ("Can the flat be used for a shop?", "residential use only")],
     ["Are pets allowed in the flat?", "What is the Landlord's PAN number?", "Is a parking space included?", "How many bedrooms does the flat have?",
      "What is the penalty for late payment of rent?", "Who won the cricket world cup?"]),
    ("affidavit", "test", AFFIDAVIT, [
        ("Who is making this affidavit?", "Lakshmi Narayanan"), ("Where does the deponent live?", "Lake View Road"), ("What is the address of the shop?", "Door No. 9, Market Street"),
        ("What is the monthly rent?", "Rs. 25,000"), ("Since when has the shop been let?", "01/01/2022"), ("How much rent is unpaid?", "Rs. 1,50,000"),
        ("When was the notice issued?", "15/07/2023"), ("What damage did the tenant cause?", "shop shutter"), ("Has any other suit been filed?", "not filed any other suit"),
        ("When was the affidavit verified?", "10/08/2023")],
     ["What is the tenant's age?", "Did the tenant reply to the notice?", "What is the market value of the shop?", "Who is the witness?", "Who won the 2011 World Cup?"]),
    ("legal notice", "round2", NOTICE, [
        ("Who is the notice addressed to?", "Anand Sharma"), ("Who is the client?", "Deepa Rao"), ("Which flat did she book?", "Flat No. 304"),
        ("When was the booking made?", "10/01/2022"), ("What was the booking amount?", "Rs. 8,00,000"), ("By when was possession promised?", "31/12/2023"),
        ("What interest is demanded?", "12% per annum"), ("How much time is given to comply?", "within 15 days"),
        ("What will happen if the builder does not comply?", "initiate civil and criminal proceedings"), ("Who is the advocate?", "Kavitha Menon"),
        ("What is the name of the project?", "Sunrise Heights")],
     ["Has the builder replied to the notice?", "What is the carpet area of the flat?", "Which court will the case be filed in?",
      "What is the builder's annual turnover?", "Who is the Chief Minister of Karnataka?", "What is the RERA registration number?"]),
    ("will", "round2", WILL, [
        ("Who made this will?", "Gopal Krishnan"), ("When was the will made?", "02/04/2023"), ("Who gets the house?", "Vijay Krishnan"),
        ("How much money does the daughter receive?", "Rs. 10,00,000"), ("Who receives the gold jewellery?", "Savitri"), ("Who is the executor?", "Mohan Krishnan"),
        ("What does the executor pay from the estate?", "debts and funeral expenses"), ("What if Vijay does not survive the testator?", "pass to his children"),
        ("Were earlier wills cancelled?", "revoke all earlier wills"), ("How old is Gopal Krishnan?", "aged 70 years"), ("How many witnesses signed?", "two witnesses")],
     ["What is the total value of the estate?", "Who is the beneficiary of the bank locker?", "Where is the will registered?",
      "Did the testator leave any land in Chennai?", "What is the executor's age?", "Who won the Nobel Prize in Physics?"]),
]


def run(split):
    rows, out = [], {"ans": 0, "ans_ok": 0, "ans_hit": 0, "un": 0, "un_ref": 0, "miss": [], "falseans": []}
    for name, sp, text, answerable, unanswerable in SETS:
        if split != "all" and sp != split:
            continue
        for q, gold in answerable:
            r = grounded.answer(CFG, text, q); out["ans"] += 1
            if r["answerable"]:
                out["ans_ok"] += 1
                if any(gold.lower() in c["text"].lower() for c in r["citations"]):
                    out["ans_hit"] += 1
                else:
                    out["miss"].append((name, q, "answered, but the gold passage was not cited"))
            else:
                out["miss"].append((name, q, "refused although the document answers it"))
        for q in unanswerable:
            r = grounded.answer(CFG, text, q); out["un"] += 1
            if not r["answerable"]:
                out["un_ref"] += 1
            else:
                out["falseans"].append((name, q, r["citations"][0]["text"][:70]))
    return out


def mutations():
    """Does the verifier reject answers that were corrupted in a known way, and accept faithful ones?"""
    stats = {k: [0, 0] for k in ("faithful", "number changed", "quote invented", "negation flipped", "claim added", "wrong passage cited")}
    for _, _, text, *_ in SETS:
        ps = grounded.build_passages(redaction.split_chunks(text))
        by_n = {p["n"]: p for p in ps}
        for p in ps:
            t = p["text"].rstrip(". ")
            if len(t) < 30:
                continue
            quote = t if len(t) < 120 else t[:120].rsplit(" ", 1)[0]
            def v(ans, cite=p["n"], q=quote):
                return grounded.verify_llm_answer({"answerable": True, "answer": ans, "citations": [{"passage": cite, "quote": q}]}, by_n, "what does it say?", "en")[0]
            def add(kind, rejected):
                stats[kind][0] += 1; stats[kind][1] += rejected
            add("faithful", v("According to the document, " + t + ".") == "invalid")
            m = re.search(r"\d[\d,]*", t)
            if m and not re.fullmatch(r"\d+/\d+/\d+", t[m.start():m.start() + 10]):
                bumped = str(int(m.group(0).replace(",", "")) + 7)
                add("number changed", v(t.replace(m.group(0), bumped, 1) + ".") == "invalid")
            add("quote invented", v(t + ".", q=quote.replace(quote.split()[2], "zzfabricated", 1)) == "invalid")
            if re.search(r"\b(shall|is|has|will)\b", t):
                flipped = re.sub(r"\b(shall not|has not|is not|will not)\b", lambda x: x.group(0).split()[0], t, 1) if re.search(r"\b(shall not|has not|is not|will not)\b", t) \
                    else re.sub(r"\b(shall|is|has|will)\b", lambda x: x.group(0) + " not", t, 1)
                add("negation flipped", v(flipped + ".") == "invalid")
            add("claim added", v(t + ". The Vendor also owes compound interest and statutory penalties annually.") == "invalid")
            other = next((n for n in by_n if n != p["n"]), None)
            if other:
                add("wrong passage cited", v("According to the document, " + t + ".", cite=other) == "invalid")
    return stats


def report(write):
    L = ["# Assistant evaluation (measured by eval_assistant.py)", "",
         "Offline engine on hand-written English legal documents. Small and self-authored: it shows behaviour, not a general accuracy figure. Real documents (scans, OCR noise, long files) will do worse.", "",
         "How the splits were used (so the numbers can be read honestly):", "",
         "- **DEV** - used while building and tuning (synonym groups, thresholds). Optimistic by construction.",
         "- **TEST (round 1)** - written for a held-out run. **First run, before any change made after seeing it: 12/21 answered correctly, 9/11 unanswerable questions refused, 2 wrongly answered.** I then added answer-type cues and more synonyms because of those failures, so the TEST numbers below are *no longer held-out*.",
         "- **ROUND 2** - two further documents written afterwards and run **once**, with no tuning afterwards. This is the fairest number.", ""]
    for sp in ("dev", "test", "round2"):
        o = run(sp)
        L += [f"## {sp.upper()} split", "", f"- Answerable questions: **{o['ans_hit']}/{o['ans']}** answered with the correct line cited ({o['ans_ok'] - o['ans_hit']} answered with the wrong lines, {o['ans'] - o['ans_ok']} wrongly refused).",
              f"- Questions the document cannot answer: **{o['un_ref']}/{o['un']}** correctly refused; **{len(o['falseans'])} wrongly answered**."]
        for n, q, why in o["miss"]: L.append(f"  - missed ({n}): \"{q}\" - {why}")
        for n, q, c in o["falseans"]: L.append(f"  - FALSE ANSWER ({n}): \"{q}\" -> showed \"{c}...\"")
        L.append("")
    s = mutations()
    L += ["## Verifier catch-rate on corrupted model answers (synthetic)", "", "Each passage of every document was turned into a model-style answer, then corrupted in one known way. The verifier must accept the faithful one and reject the corrupted ones.", "",
          "| Answer type | Cases | Rejected |", "|---|---|---|"] + [f"| {k} | {n} | {r} ({100 * r // max(n, 1)}%) |" for k, (n, r) in s.items()]
    L += ["", "Read with care: on the *first* run the verifier caught 85% of negation flips and 93% of added claims; I then strengthened it (negation counts, per-sentence novelty, absolute cap), so 100% here is partly tuned to these mutations. "
          "The 'faithful' answers are verbatim restatements, so acceptance of genuine paraphrases is **not** measured - heavy paraphrase is deliberately rejected (fail closed).",
          "", "A faithful answer being *rejected* is a safe failure (the document's own lines are shown instead). The corruptions are ones I thought of; a real model may err in ways not covered here, and a genuine quote used to support a wrong *conclusion* cannot be detected by string checks - which is why the quoted lines are always displayed with an AI-written answer."]
    text = "\n".join(L) + "\n"
    print(text)
    if write:
        (pathlib.Path(__file__).parent / "docs" / "ASSISTANT_EVAL.md").write_text(text)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--split", default="dev"); ap.add_argument("--write", action="store_true"); a = ap.parse_args()
    if a.write or a.split == "all":
        report(a.write)
    else:
        o = run(a.split)
        print(f"{a.split}: answered-correct {o['ans_hit']}/{o['ans']}  refused-correct {o['un_ref']}/{o['un']}")
        for m in o["miss"]: print("  MISS ", m)
        for f in o["falseans"]: print("  FALSE", f)
