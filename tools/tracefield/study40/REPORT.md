# When apparent corroboration fails

TraceField 4.0 software studies, 29 December 2026. Stephen Coston. Report and synthetic results CC BY 4.0. Source code Apache 2.0.

Six exploratory checks test the review findings against frozen software or synthetic ground truth. The final two studies have protocols and software rehearsals only. No human results, external replication, live AI calls or enterprise outcomes. The [v3 archive](https://doi.org/10.5281/zenodo.25738164) describes earlier work only.

## Methods and results

Use Node 24 from tools/tracefield. Run `node study40/run.cjs --verify` to compare the deterministic outputs against [results.json](results.json) and the public copy. Run without the flag in a disposable checkout to regenerate both files. Inspect [the generator](run.cjs) first. Each study uses the same implementation team for design and testing. Repeated templates measure code behavior. Do not calculate population confidence intervals from these runs.

### TF-401. Can source declarations prevent false corroboration?

The engine saw two records with a matched claim and time, 40 invented calibration outcomes and a favorable analyst estimate. The experiment varied declarations or shared identifiers. The outcome was a positive draft, never a release. Each row repeats a structural test 100 times across alternating open and closed statuses.

Condition | v3 positives | v4 positives
---|---:|---:
Independent control |100|100
Explicit denial in explanation |100|0
Unknown classification |100|0
Shared original ID |0|0
Concealed common origin falsely verified |100|100
Shared glossary only |0|100

The concealed case deliberately has the same visible inputs as the control. No classifier can recover an absent distinction from those inputs alone. Obtain independent acquisition evidence. An unknown dependency and a verified absence of dependency require different decisions.

### TF-402. Can stricter claim checking reject contradictions?

Seven authored language patterns in English, Russian, Chinese, Spanish, French, German and Arabic each included support, negation, future wording and a different entity. Aliases were supplied. See the literal templates in the generator. v3 accepted 28/28. v4 accepted all seven positive controls and abstained on all 21 challenges. Some forms are telegraphic. This compares a dictionary with a restricted grammar and an alias check. It does not compare learned inference models or establish native-language accuracy. Evaluate natural text with independent bilingual judges, unseen domains and a fixed abstention budget before generalizing.

### TF-403. Does record position affect discovery?

A repeated short string appeared at six offsets in 500 reports. The earlier capped screen found it at offsets 0, 25 and 98. The new exact index found it at those offsets and 100, 200 and 498. In a separate [scale check](scale.cjs), 500, 5,000 and 50,000 records were each indexed in both orders. One observed Node 24 run took 15, 96 and 789 ms respectively for both orders together, with process high-water memory of 42,952, 72,028 and 252,000 KiB. Values are host-dependent. This checks indexing, not end-to-end latency, all semantic relationships or database concurrency. Full sensitivity analysis caps inputs at 500.

### TF-404. How much work could a dependency alert create?

Reweight the [v3 follow-up](../followup30.json) using 544/2,000 repeats and 461/2,000 independent pairs newly flagged. At 10% incoming repeat prevalence, expect 272 true and 2,074.5 independent flags per 10,000 pairs. Precision is 11.59%. At an assumed three minutes each this is 117.325 hours. At 1% and 50%, projected precision is 1.18% and 54.13%. These are scenario averages and assume transportable conditional rates. The v4 grouped queue has different rules. Do not use this projection to staff a v4 deployment.

### TF-405. What does a future timestamp change?

We moved collection, ingestion, effective time or event time one millisecond, one second, one minute and one day past the simulated decision time. v3 accepted 16/16. v4 accepted 0/16. Both rejected four future calibration outcomes. Moving collection alone also violates ingestion order. Rehearse corrections with independently recorded clocks before applying this to real investigations.

### TF-406. Does probabilistic fusion outperform majority voting?

Seed 4072026. Each of three scenarios contains 4,000 binary draws with a balanced truth prior. Three sources have assumed symmetric reliability of .90, .65 and .65. In the copying scenario, the third vote repeats the second half the time. Family Bayes receives the true copy flag. During drift, first-source accuracy falls to .35 while the model still assumes .90. Majority emits hard binary probabilities. Brier comparisons favor forecasts allowed to express uncertainty. The majority baseline is not the deployed decision gate.

Scenario | Majority accuracy | Bayes accuracy | Family Bayes accuracy | Brier, majority / Bayes / family
---|---:|---:|---:|---
Independent |83.40%|90.33%|90.33%|.1660 / .0809 / .0809
Copying |73.90%|89.75%|89.75%|.2610 / .0898 / .0872
Source drift |59.35%|36.23%|36.23%|.4065 / .4527 / .4527

The strongest source dominates this design. Removing known copies improves Brier modestly without changing accuracy. The reversal under drift is a reason to keep posterior estimates advisory. No general superiority follows.

## TF-407 and TF-408. Human evaluation pending

Use the [protocol](../TRIAL.md) and [institutional materials](../study22/). Obtain an applicable review determination, voluntary informed consent, independent case adjudication and a frozen analysis plan before enrollment. Plan 30 participants across ten randomized triples, 24 matched cases each. Treat the first 30 as feasibility work. Design confirmatory sample size from independent estimates of analyst and case variation. The current aid is a frozen 11-neighbor classifier and the TraceField arm exposes a deterministic replay summary. These arms cannot establish efficacy of LLMs or the entire new interface.

TF-407 measures transitions from initially correct judgments to a specific wrong suggestion. Use wrong-suggestion opportunities with initially correct judgments as the denominator and report undefined at zero. Also measure rescue, any error, confidence and switches without aid on the same eligible cases. Maintain first-response ordering and equal exposure time. The current local HTML is suitable for supervised rehearsal. It cannot enforce physical blinding or prevent inspection of embedded aids.

TF-408 compares final correctness by randomized arm. Secondary outcomes are elapsed time, Brier score, high-confidence mistakes and unsupported decisions. Use block-level sign permutations with Holm correction across three contrasts and bootstrap whole blocks for the fixed case set. Estimate generalization to new cases separately using crossed analyst and case effects. Record attrition bounds before reveal and retain initial allocation.

Run `node trial.cjs rehearse /new/private/directory` with an unused destination. The [scripted rehearsal](rehearsal.json) produced 30 packets, 720 responses, 24 shared cases, six classifier disagreements, zero replay mismatches and three null contrasts. The participant count is zero. Do not count scripted responses as decisions by analysts.

## Research basis

- [NIST AI RMF](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) motivates testing generalization and drift.
- [ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) informs alternative analysis and uncertainty checks. No certification is claimed.
- [W3C PROV-O](https://www.w3.org/TR/prov-o/) informs derivation and primary source distinctions.
- [SemEval multilingual claim retrieval](https://aclanthology.org/2025.semeval-1.323/) provides an external direction for matching. Retrieval alone does not establish entailment.
- [Automation bias and verification complexity](https://pmc.ncbi.nlm.nih.gov/articles/PMC7651899/) informs first judgments and advice exposure.
