# Assistant evaluation (measured by eval_assistant.py)

Offline engine on hand-written English legal documents. Small and self-authored: it shows behaviour, not a general accuracy figure. Real documents (scans, OCR noise, long files) will do worse.

How the splits were used (so the numbers can be read honestly):

- **DEV** - used while building and tuning (synonym groups, thresholds). Optimistic by construction.
- **TEST (round 1)** - written for a held-out run. **First run, before any change made after seeing it: 12/21 answered correctly, 9/11 unanswerable questions refused, 2 wrongly answered.** I then added answer-type cues and more synonyms because of those failures, so the TEST numbers below are *no longer held-out*.
- **ROUND 2** - two further documents written afterwards and run **once**, with no tuning afterwards. This is the fairest number.

## DEV split

- Answerable questions: **22/22** answered with the correct line cited (0 answered with the wrong lines, 0 wrongly refused).
- Questions the document cannot answer: **11/11** correctly refused; **0 wrongly answered**.

## TEST split

- Answerable questions: **20/21** answered with the correct line cited (0 answered with the wrong lines, 1 wrongly refused).
- Questions the document cannot answer: **9/11** correctly refused; **2 wrongly answered**.
  - missed (rental agreement): "Can the flat be used for a shop?" - refused although the document answers it
  - FALSE ANSWER (affidavit): "Did the tenant reply to the notice?" -> showed "I issued a notice demanding payment on 15/07/2023, which the tenant ig..."
  - FALSE ANSWER (affidavit): "What is the market value of the shop?" -> showed "I am the owner of the shop bearing Door No. 9, Market Street, Madurai...."

## ROUND2 split

- Answerable questions: **18/22** answered with the correct line cited (0 answered with the wrong lines, 4 wrongly refused).
- Questions the document cannot answer: **12/12** correctly refused; **0 wrongly answered**.
  - missed (legal notice): "Who is the notice addressed to?" - refused although the document answers it
  - missed (legal notice): "What will happen if the builder does not comply?" - refused although the document answers it
  - missed (legal notice): "What is the name of the project?" - refused although the document answers it
  - missed (will): "How much money does the daughter receive?" - refused although the document answers it

## Verifier catch-rate on corrupted model answers (synthetic)

Each passage of every document was turned into a model-style answer, then corrupted in one known way. The verifier must accept the faithful one and reject the corrupted ones.

| Answer type | Cases | Rejected |
|---|---|---|
| faithful | 58 | 0 (0%) |
| number changed | 24 | 24 (100%) |
| quote invented | 58 | 58 (100%) |
| negation flipped | 28 | 28 (100%) |
| claim added | 58 | 58 (100%) |
| wrong passage cited | 58 | 58 (100%) |

Read with care: on the *first* run the verifier caught 85% of negation flips and 93% of added claims; I then strengthened it (negation counts, per-sentence novelty, absolute cap), so 100% here is partly tuned to these mutations. The 'faithful' answers are verbatim restatements, so acceptance of genuine paraphrases is **not** measured - heavy paraphrase is deliberately rejected (fail closed).

A faithful answer being *rejected* is a safe failure (the document's own lines are shown instead). The corruptions are ones I thought of; a real model may err in ways not covered here, and a genuine quote used to support a wrong *conclusion* cannot be detected by string checks - which is why the quoted lines are always displayed with an AI-written answer.
