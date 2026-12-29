# TraceField 1.0 | Can a reviewer reconstruct the evidence?

Stephen Coston · 28 December 2026 · exploratory technical validation, first edition

[Study package](https://tracefield.stephencoston27.chatgpt.site/TraceField-study-1.0.zip) · [Frozen results](results.json) · [Translation log](translations.tsv)

## Scope and design

This is an executable software pilot with five research questions. There were zero human participants, no protected case records, and no independent laboratory or peer review. The design was developed alongside the software. It was not preregistered. Counts describe a constructed challenge set. The generator determines the distribution of cues, the queries are clustered within records and the translations repeat one scenario. Population confidence intervals and significance tests would give misleading precision here.

### 1. Can analysts reconstruct a historical assessment?

We tested a prerequisite, recovery of the text available by collection time. Three sets of 25 fictional links had one through 25 successive versions, one minute apart. For each version the production merge and as-of functions were queried one second after capture, using final retained state. Exact text was the reference. Among 975 queries, 930 returned the correct text (95.4%), 45 returned nothing and zero returned the wrong text. All misses preceded the earliest retained record in the 15 overflowing histories. The old six-version ceiling would allow at most 405 of these queries by construction. Version 1.0 keeps 20 versions and warns on revision loss. The 200-link limit still applies. Preserve the source files. This exercise excludes late arrivals, missing captures, analyst rationale and changes to conclusions.

### 2. How often does AI mistake repetition for corroboration?

One research-only logistic classifier predicted shared origin. Of 200 repeated holdout pairs it called **61 independent (30.5%)**. All 61 were among the 88 repeats without a common URL. It also flagged 21 of 200 independent pairs as repeated. A matching link can be shared context, and different links can repeat one source. Never count a missing flag as corroboration.

Seed 2718 generated 1,200 balanced pairs with different post URLs. First 800 for fitting, final 400 for testing. Pair IDs do not overlap, templates do. Conditional on repeated vs independent origin, probabilities for common URL were .60 vs .08, copied wording .55 vs .15 and attribution .65 vs .25, independently sampled. These are experimental assumptions. The production review function normalizes tracking parameters. Its shared-link flag, exact stripped wording and a bulletin marker fed scikit-learn logistic regression with default regularization and a 0.5 cutoff. No origin labels or IDs entered the feature vector. This does not estimate LLM or field performance.

### 3. How much does translation alter conclusions?

Five live MyMemory requests through Social monitor translated the same constructed incident from Spanish, French, German, Italian and Portuguese to English. All 15 checks retained port closure until 18:00, no train cancellation and two open roads. German rendered roads as streets, accepted for the count and status test. This distinction could matter for routing. The English patterns in study.py encode a retrospective reading of the saved outputs, not a general semantic evaluator. No bilingual panel scored the text. No new provider call occurs during replication.

### 4. Does assistance improve accuracy or accelerate decisions?

| Paired condition | Correct / 400 | Missed repeats | False alarms | Median batch time (IQR), µs |
| --- | --- | --- | --- | --- |
| Common URL only | 294 (73.5%) | 88 | 18 | 1.09 (1.08–1.10) |
| Logistic classifier | 318 (79.5%) | 61 | 21 | 47.17 (45.46–49.59) |

The classifier fixed 27 calls and broke three. Timing used a monotonic counter, one warm-up and 100 runs per method on precomputed features. The rule copies a flag column, the model includes prediction overhead. Feature collection, network, UI and analyst time were excluded. The six-point gain and longer compute time apply to this fixture only. Human speed and accuracy remain open.

### 5. Can independent examiners reproduce findings?

Python selected the latest eligible timestamp from the last 20 source entries. It agreed with JavaScript in 975/975 cases, including 45 mutual omissions. A second execution reproduced the frozen digest and decisions. Agreement can mask missing evidence. This is a same-environment cross-check by two implementations with a shared specification. No examiner reliability estimate is available.

## Reproduce

Run from this directory with Node 24.24 and Python 3.12.16. Create an isolated environment, then run:

~~~sh
python -m pip install numpy==2.3.5 scikit-learn==1.8.0
python study.py
~~~

The default verifies results.json including the generated input/output SHA-256 and ordered decisions (1 indicates repetition). Timings vary and are excluded from equality checks. Use --record only in a separate copy to create a new reference. The digest detects change relative to the reference, without authenticating its author. The download contains the necessary production modules. The full repository also provides npm test.

## Prospective examiner protocol

Before recruitment, obtain relevant institutional review, consent and a data management plan. Preregister hypotheses and exclusion rules. Pilot for variance and size the study for a paired accuracy difference with examiner and case clustering. Use unseen cases independently labeled by two adjudicators, resolve disagreements before locking the key, and include missing evidence, paraphrases and conflicting sources. Freeze model versions and exact prompts. Use bilingual reviewers and native-language originals for translation comparisons. Separate training from testing by incident and source family.

Randomize examiners within experience strata to counterbalanced assisted and unassisted blocks with matched, nonrepeated cases. Provide identical hashed evidence to independent examiners assigned the same condition. Lock each response before revealing the key. Record case digest, cutoff, evidence IDs, original and translated conclusions, source count, confidence, abstention, condition and elapsed seconds. Score historical decisions and independent-source counts against the key. Report translation reversals by language, missed repeats, false alarms, accuracy, abstentions and time separately. Estimate paired differences with case and examiner effects, 95% intervals and both raw examiner agreement and Cohen’s kappa for paired categorical decisions. Publish deidentified results and deviations separately.

[Forensic validation guidance](https://www.nist.gov/programs-projects/validation-assessment-tool-forensic-methods) · [Berkeley Protocol](https://www.ohchr.org/en/publications/policy-and-methodological-publications/berkeley-protocol-digital-open-source) · [MyMemory API](https://mymemory.translated.net/doc/spec.php)

The study does not validate biometric performance, navigation, media authenticity, source reliability or production security.
