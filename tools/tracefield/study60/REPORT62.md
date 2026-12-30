# TraceField 6.2 — When agreement hides shared errors

Stephen Coston · 30 December 2026 · Exploratory supplement covering versions 6.1 and 6.2 · CC BY 4.0

## When does agreement mislead?

In a replay of 32 synthetic cases from TraceField 6.0, requiring two matching votes gave 8 correct and 24 wrong decisions. Raising the threshold to three kept the same 8 correct decisions, left 16 wrong and deferred 8. Four votes deferred all 32. Grouping models with identical errors also deferred every case at two votes. That grouping used the answer key, so it cannot guide live decisions. (RQ16, RQ22)

## What changes when reports share a source?

For two binary reports with 80% accuracy each, we calculated the probability of agreement and the error rate among agreements. At 0%, 25%, 50%, 75% and 100% probability of sharing one measurement, agreement rose from 68% to 76%, 84%, 92% and 100%. Error among agreements rose from 5.88% to 10.53%, 14.29%, 17.39% and 20%. Independent errors otherwise give a joint error probability of 0.04. Shared errors give 0.20. These are exact model calculations. (RQ23)

## Can a review tool recognize copies?

Three independent binary sources at 80% accuracy gave 10.4% majority error. Counting one source three times raised it to 20%. Removing known copies restored 10.4%. Across 2,400 repeated metadata checks with eight language tags and six domain labels, TraceField linked all 1,440 declared relationships, missed all 480 concealed relationships and falsely linked none of 480 separate pairs. Five repeated patterns test bookkeeping. Hidden origins still require investigation. (RQ17, RQ18, RQ24)

## Which statements fooled the rules?

We wrote four port statements for each of seven languages, testing Chinese in both simplified and traditional scripts. The expected labels were open, closed, uncertain and uncertain for an affirmative opening, closure, possibility and qualified or negated opening. The rules matched 28/32. They read Spanish and Arabic negations as open and missed Spanish and French closures. After tuning on these same examples, they matched 32/32. Independent bilingual review remains necessary. (RQ20)

## Does the quotation support the claim?

We changed one quotation in a two-report English example about Pier 7. The original rules held 0/5 misleading variants. Revised rules held 5/5 covering conflicting status, wrong pier, uncertainty, past status and negation. The direct match still went to peer review. This small regression test cannot establish general language comprehension. (RQ21)

## How much does age matter?

Across ten seeds, each with 2,000 simulated paths of eight 15-minute steps, a forecast using the true probability of change outperformed carrying the last state forward. At change probabilities of 1%, 10% and 25% per step, the respective mean Brier scores were 0.0434 vs 0.0460, 0.1972 vs 0.2953 and 0.2395 vs 0.4377. Lower scores indicate smaller squared probability errors. Real change rates are unknown. (RQ19, RQ30)

## When is another check worthwhile?

Nine theoretical binary decisions compared expected loss before and after another observation. With equal prior odds and symmetric 80% accuracy, expected error fell from 50% to 20%. The break-even price of the check is 30% of the cost of a wrong decision under these assumptions. No operational costs were measured. (RQ29)

## What can a digest verify?

SHA-256 detected all 100 single-bit changes against a fixed reference digest of the test payload. This checks for changed bytes. It cannot authenticate the source or establish truth. (RQ25)

## Limits and replication

These are exploratory replays, simulations and software checks. No human participants were enrolled for RQ26–28. Independent cases, a blinded eight-model comparison and a full operational observation window remain outstanding. The earlier replay is archived under DOI 10.5281/zenodo.25772710.

## Reproduction

From tools/tracefield, run node study60/validate61.cjs --verify, python study60/experiment61.py and node study60/check62.cjs. Compare with dist/validation61.json, study60/experiment61.json and study60/retest62.json. The original fixture observations are in study60/check62.json. The baseline code is at commit 2ba6a1da13d80a53fc9bf2ad1754d53066f6eb0b. Code is licensed under Apache 2.0.

https://github.com/Scoston/AI-DFIR/tree/feature/tracefield/tools/tracefield/study60
