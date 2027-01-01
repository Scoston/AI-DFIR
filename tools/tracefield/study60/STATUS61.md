# TraceField 6.1 engineering preview · 2026-12-30

[6.3 follow-up with evidence and remaining verification](../study63/STATUS.md) · [Pilot DOI](https://doi.org/10.5281/zenodo.25798414)

[Earlier 6.0 DOI](https://doi.org/10.5281/zenodo.25772710) covers the 32-case replay and controlled evidence checks only. [TraceField 6.2 · When agreement hides shared errors](https://doi.org/10.5281/zenodo.25796844) · [Results](https://tracefield.stephencoston27.chatgpt.site/research/#v62) · [Report](REPORT62.md) See [prior 50 requirements](STATUS.md) for existing work. Code Apache-2.0, original text CC BY 4.0.

From tools/tracefield run `node study60/validate61.cjs --verify`, `node study60/score61.cjs`, `node study60/test.cjs` and `node ops/timing-test.mjs`. To score a JSON array of resolved binary forecasts pass its path to score61.cjs. Each row requires model, family, event, domain, language, p (0–1 or null for abstention), y (0/1), issued and resolved timestamps. Include every expected row. Scores describe answered cases. Drift compares the last two 20-answer windows. No confidence thresholds validated.

Decision review joins declared identifiers, normalized documents, origins and supplied digests. Removal reports counts, not probabilities. Omitted references may hide common sources. Feed metadata is optional and supplied by the user. Dynamic feeds become stale after due plus two minutes. Heartbeat is a separate measure.

Five repeated synthetic patterns across eight language tags and six domain tags yield 2,400 checks. No natural-language interpretation, sealed test set, field accuracy or live model inference. Linked 1,440/1,440 explicit cases, 0/480 hidden and 0/480 separate. No population inference.

|ID|Requirement|Change in this update|
|---|---|---|
|1|Model independence|Offline scorer only|
|2|Domain and language reliability|Offline scorer only|
|3|Calibration|Offline scorer only|
|4|Abstention|No new completion claimed|
|5|Distribution shifts|No new completion claimed|
|6|Model drift|Offline scorer only|
|7|Model lineage|Offline scorer only|
|8|Causal inference|No new completion claimed|
|9|Counterfactual review|Partial review or freshness checks|
|10|Claim verification|No new completion claimed|
|11|Bayesian updating|No new completion claimed|
|12|Probabilistic dependency graph|No new completion claimed|
|13|Time decay|No new completion claimed|
|14|Sensitivity|Partial review or freshness checks|
|15|Monte Carlo|No new completion claimed|
|16|Hypothesis probability|No new completion claimed|
|17|Missingness|No new completion claimed|
|18|Information value|No new completion claimed|
|19|Decision loss|No new completion claimed|
|20|Forecast scoring|Offline scorer only|
|21|Requirements management|No new completion claimed|
|22|Indicators|No new completion claimed|
|23|Competing hypotheses|No new completion claimed|
|24|Standards|No new completion claimed|
|25|Source vs claim credibility|No new completion claimed|
|26|Gap register|No new completion claimed|
|27|Signed dissent|No new completion claimed|
|28|Assessment versions|No new completion claimed|
|29|Executive brief|No new completion claimed|
|30|Reversal indicators|No new completion claimed|
|31|Narrative clustering|No new completion claimed|
|32|Coordination|No new completion claimed|
|33|Narrative history|No new completion claimed|
|34|Media reuse|No new completion claimed|
|35|Time inconsistencies|Partial review or freshness checks|
|36|Source genealogy|Partial review or freshness checks|
|37|Context manipulation|No new completion claimed|
|38|Corroboration|Partial review or freshness checks|
|39|Revision history|No new completion claimed|
|40|Deception tests|Partial review or freshness checks|
|41|Chinese evaluation|No new completion claimed|
|42|Native entity resolution|No new completion claimed|
|43|Transliteration|No new completion claimed|
|44|Semantic equivalence|No new completion claimed|
|45|Terminology|No new completion claimed|
|46|Temporal graphs|No new completion claimed|
|47|Ownership|No new completion claimed|
|48|Supply chains|No new completion claimed|
|49|Coverage|No new completion claimed|
|50|Long baselines|No new completion claimed|
|51|Radar|No new completion claimed|
|52|Multispectral|No new completion claimed|
|53|Landsat|No new completion claimed|
|54|Registration|No new completion claimed|
|55|Cloud and season correction|No new completion claimed|
|56|Location uncertainty|No new completion claimed|
|57|Aircraft history|No new completion claimed|
|58|AIS quality|No new completion claimed|
|59|Cross-sensor checks|No new completion claimed|
|60|Change detection|No new completion claimed|
|61|Timestamp receipts|No new completion claimed|
|62|Immutable storage|No new completion claimed|
|63|Custody|No new completion claimed|
|64|Acquisition manifest|No new completion claimed|
|65|Signed export|No new completion claimed|
|66|C2PA trust|No new completion claimed|
|67|Transformation history|No new completion claimed|
|68|Replay|No new completion claimed|
|69|Retention|No new completion claimed|
|70|Forensic export|No new completion claimed|
|71|Standby host|No new completion claimed|
|72|Central storage|No new completion claimed|
|73|Dead-man monitor|No new completion claimed|
|74|Queue|No new completion claimed|
|75|Quotas|No new completion claimed|
|76|Schema drift|No new completion claimed|
|77|Freshness enforcement|Partial review or freshness checks|
|78|Reliability scorecards|No new completion claimed|
|79|Disaster tests|No new completion claimed|
|80|Completeness|No new completion claimed|
|81|Identity|No new completion claimed|
|82|Roles|No new completion claimed|
|83|Isolation|No new completion claimed|
|84|Secrets|No new completion claimed|
|85|Document isolation|No new completion claimed|
|86|AI permissions|No new completion claimed|
|87|Redaction|No new completion claimed|
|88|Inventory|No new completion claimed|
|89|Audit|No new completion claimed|
|90|Shutdown|No new completion claimed|
|91|Uncertainty map|No new completion claimed|
|92|Source removal|Implemented for declared relationships in decision review|
|93|Bias checks|No new completion claimed|
|94|Machine-readable assessment|Partial review or freshness checks|
|95|Forecast ledger|Offline scorer only|
|96|Reassessment|Partial review or freshness checks|
|97|Disagreement|Partial review or freshness checks|
|98|Sufficiency|Partial review or freshness checks|
|99|Consequences|No new completion claimed|
|100|AI auditor|No new completion claimed|

## Research register
RQ16 dependency voting, 17 duplicate inflation, 18 concealed origin, 19 evidence age, 20 translation, 21 verification, 22 abstention, 23 sensor fusion, 24 misleading evidence, 25 reproducibility, 26 uncertainty displays, 27 persuasion, 28 competing hypotheses, 29 information cost, 30 reassessment.

[Exploratory results](experiment61.json) · [Reproduce with Python 3](experiment61.py). Run python study60/experiment61.py from tools/tracefield. All 15 remain open for confirmatory testing.

- RQ16 and 22. Replaying 32 labels at two votes produced 8 correct and 24 incorrect. Grouping identical error vectors deferred every case at two votes. Grouping uses test truth and cannot be deployed. This illustrates the cost of lost coverage.
- RQ17 and 24. Enumerating all outcomes of three independent binary sources at 80% accuracy gives 10.4% majority error. Giving the first three votes instead of one raises error to 20%. Collapsing known copies restores 10.4%. This assumes perfect lineage information.
- RQ18. Hidden-origin negative controls found no undeclared links.
- RQ19 and 30. Across ten seeds with 2,000 trajectories each and eight 15-minute steps per trajectory, assuming a 10% independent flip probability per step, the known-process forecast scored 0.1972 Brier vs 0.2953 for persistence. The model knows the generating probability. No real-world advantage established.
- RQ29. Nine idealized binary tests compare expected loss before and after a measurement. At equal prior probability and symmetric 80% accuracy the break-even cost equals 30% of the cost of a wrong decision. No observed costs.
- RQ20, 21, 23 and 25 now have [exploratory checks](REPORT62.md). RQ26–28 remain untested. RQ20 needs bilingual adjudication and RQ26–28 need participants. Before confirmatory evaluation freeze labels and splits by event, reserve independent data, preregister baselines and measure confidently wrong decisions, coverage, Brier score, cost and latency with event-clustered intervals. The later eight-checkpoint pilot used 48 synthetic cases. The full independent 2,400-case benchmark is outstanding.

Production acceptance remains unverified. Targets include 99.9% availability, 99% quarter-hour coverage, 30-minute maximum gap, recovery within 15 minutes of detection, under 1% duplicate notifications, complete receipts and restore success, and zero silent stale acceptance in tests.
