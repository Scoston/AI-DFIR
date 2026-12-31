# TraceField 8.0 · What survives an independent evidence check?

Stephen Coston • 31 December 2026 • Exploratory software study and secondary analysis
[Workbench](https://tracefield.stephencoston27.chatgpt.site/review.html) · [7.1 predecessor](https://doi.org/10.5281/zenodo.25814008)

## Main result

A timestamp check removed 21 errors from 44 decisions by eight-model voting on 48 archived synthetic cases. The remaining 23 answers were correct. All 24 cases involving conflicts or missing evidence were deferred. When forced to the same coverage, vote ranking alone produced 15–19 correct answers depending on ties. The checker uses the generator's exact language and time conventions. No model was retrained. No field accuracy follows from this result.

A different test exposed the limits of this approach. In 100 deliberately constructed stress cases the browser reviewer passed 18 drafts, including six errors where two sources were wrong together. Of 76 correct labels it held 64, often because evidence quality was deliberately impaired. Accuracy among retained cases was 12/18, below the original 76/100. A correct label does not guarantee adequate evidence. There were 16 scenarios repeated for two labels and three languages plus four translation mismatches. These are dependent software fixtures with designed frequencies, not a prevalence sample. No independent human validation was performed. Never grant the reviewer release authority.

## Reproduction

Run `python3 -B evaluate.py` in this directory with Python 3.12.16 and Node 24. No packages, credentials or model weights required. Open review.html with its adjacent scripts in a secure browser context. The rule-based reviewer reads structured answers only, never the answer key. Batch scoring separately uses adjudicated labels. For actual evaluations, lock inputs, separate case families by source and event, blind reviewers, and retain revision history. Verify archive.json with the optional checkout argument documented in replay8. Results and report CC BY 4.0, software Apache-2.0. See the three subdirectories for methods, attribution, parameters and limitations.

## Research register

| Question | Evidence and boundary |
|---|---|
|01 Hidden origin|All six entirely invisible relationships escaped detection. Observationally identical inputs cannot identify lineage.|
|02 Deduplication|Text overlap held six copies and six independent boilerplate pairs. Semantic and multilingual recall remain open.|
|03 Translation|Four mismatched labels held. Exact templates only. Bilingual review still required.|
|04 Contradiction|Six of six explicit conflicts held. This does not estimate natural-language recognition.|
|05 Abstention|18/100 passed with six wrong. Measure coverage, missed correct answers and harm together.|
|06 Calibration|Assumed constant 0.8 correctness gives Brier 0.184 and ten-bin absolute calibration error 0.04. One occupied bin cannot establish calibration.|
|07 Correlated error|172/345 cross-family agreements wrong. Class-conditional permutation expectation 177.92 identical errors across 912 comparisons. No excess established.|
|08 Poisoning|All six fabricated citation cases held. All six consistent false-source cases passed.|
|09 Missing evidence|All six incomplete cases held. Confidence is still supplied by the author.|
|10 Removal|Each passed two-report case loses eligibility if either is removed. Conditional sensitivity only.|
|11 Satellite proxy|64 synthetic scenes. Adjusted precision 68.41%, recall 68.45% on scored pixels, 56.68% including excluded misses. No satellite field claim.|
|12 Reuse|Gradient matching detected 100/100 mild edits and 0/100 one-column shifts.|
|13 Markets|In 400 simulated control windows, benchmark adjustment reduced flags from 123 to 43. No causal inference.|
|14 Scheduling|2,640 to 2,820 covered windows of 2,880 under partially shared outages. No benefit under shared outages.|
|15 Failover|2,520 to 2,820 with equivalent fallback. Price data added zero filing coverage.|
|16 Verification|See main replay result. The replay parser and production-facing reviewer are different tests.|
|17 Temporal order|Known dependencies raised pair accuracy 77.46% to 82.69%. With noisy edges, 23 cycles held out of 200 and retained performance fell below matched baseline.|
|18–20 Human bias, time, trust|Pending ethics determination, recruitment, consent and blinded study. No participant results.|

## International review and 30 controls

The three perspectives are author-designed checks inspired by public documents. No agency participation or national performance ranking. The same evidence goes through all checks.

* [United States, ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) — alternatives, reversal criteria, uncertainty, contrary report IDs, origin counts, dissent and sensitivity. Use lab8 forecast scores for resolved forecasts. A summary cannot certify a judgment.
* [Russia, 282-FZ Article 4](https://www.rosstat.gov.ru/storage/mediabank/282-FZ-29112007.pdf#page=3) — completeness and timing. Additional author tests cover shared references, reuse, first observed publication, synchronized phrases, changing claims and missing origins. Similarity cannot establish coordination or intent.
* [China, NBS 2021](https://www.stats.gov.cn/sj/zxfb/202302/t20230203_1901137.html) — scope, time window, definition and unit comparability. Additional experiments cover multilingual alias ambiguity, benchmark shifts, dependencies and cascade scenarios. These are illustrative relationships, not live supply-chain intelligence.

Use `python3 context.py < input.json` with the case schema shown in evaluate.py. Times there are epoch seconds, grouped into 15-minute bins. Browser records and ops8 use milliseconds. Entity variants must be supplied. Counts are descriptive, not posterior probabilities.

| Control numbers | What is available and what remains |
|---|---|
|1–3|Local durable queue, replay/backfill and provider eligibility experiments. Separate production host, live equivalent filing feed and monitored failover remain outstanding.|
|4–7|Text and metadata overlap, exact conflict detection, sufficiency holds, Brier and calibration metrics. General semantic detection and externally fitted probabilities remain open.|
|8–10|Input digest, chained case log, translation reviewer declarations and deterministic regression suite. External anchors, real identity verification and bilingual adjudication remain open.|
|11–15|Timeline edges, alias map, repeated narratives, competing claim counts and contrary record search in supplied evidence. No automated open-web counterevidence collection.|
|16–20|Image registration, market adjustment, dependency simulation, per-feed freshness and archived model disagreements. Independent imagery, live economic and transport coverage validation remain open.|
|21–25|Replay, simulation, forecast scoring and rule-based dissent. Human bias study pending.|
|26–27|Local SQLite service primitives for owner, reviewer and reader. Requires trusted authenticated host, protected database and separately retained hash head. No public multiuser service.|
|28–30|Offline reproduction, result checks and package integrity manifest. External team replication and public registry verification remain distinct.|

## Preregister before involving people

Independently adjudicate cases and disputed translations before randomization. Separate baseline ability from treatment by counterbalancing unaided, AI-only assistance and TraceField assistance across unseen matched cases. Randomize misleading initial suggestions independently. For RQ18 compare wrong initial judgments retained after disconfirmation. RQ19 measures adjudicated correctness and time to submission including holds. RQ20 measures acceptance of wrong suggestions among exposed trials. Record appropriate reliance and unnecessary deferral too. Estimate sample size by simulation after a separate pilot, predefine meaningful differences, exclusions and stopping, and use participant and case random effects with multiplicity correction. Obtain applicable ethics review and consent first. Publish only deidentified aggregates. Have an external team repeat on an independently frozen corpus before operational claims.
