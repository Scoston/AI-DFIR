# TraceField 6.3 · Verification register

30 December 2026 · [Published pilot](https://doi.org/10.5281/zenodo.25798414) · [Report](REPORT.md) · [Results](results.json) · [Initial controls](../study60/STATUS.md) · [100 requirements](../study60/STATUS61.md)

## Corrections

The earlier 100-row table records changes for one release. Its 81 unchanged rows cannot establish that 81 capabilities were absent. Earlier 2,400 metadata fixtures, the new 2,400 generated strings and a future independently adjudicated evaluation are three different things. Eight local checkpoints from three families ran on only 48 cases. The 30-day study remains in progress. Each row below identifies the evidence available and the limit on claiming completion. RQ01–15 follow the grouped evidence in the earlier register. Content for those groups is a working mapping, not recovered verbatim protocol language.

|Question|Available evidence|Remaining verification|
|---|---|---|
|RQ01|Paired error correlations for eight checkpoints, including undefined constant vectors|Independent model families and unseen events|
|RQ02|Known duplicate and gap controls in review and replay|Externally labeled source chains|
|RQ03|Brier scores in simulated change processes|Prospective outcomes and calibrated uncertainty|
|RQ04|19 correct and 20 wrong at three votes with 9 held|Independent replication with thresholds fixed before evaluation|
|RQ05|65 of 91 earlier groups mixed answers with abstention|Independent bilingual adjudication|
|RQ06|Shift simulation and offline rolling score|Monitor live models against later outcomes|
|RQ07|Three-arm allocation rehearsal|Participants and blinded scoring|
|RQ08|Time-pressure and timeout fixtures|Participants and real deadline decisions|
|RQ09|Overlap and duplicate controls|Representative deceptive and benign samples|
|RQ10|Time zones, age and freshness tests|Live evidence from multiple clocks|
|RQ11|Recovered imposed translation on seven reused tiles|Independent georeferenced image pairs|
|RQ12|Two lab signers returned Trusted, Valid and Invalid as expected|Production trust list and revocation evaluation|
|RQ13|Checkpoint corruption and local restore tests|Independently operated disaster exercise|
|RQ14|Harmful-switch endpoint rehearsal|Participants and independent adjudication|
|RQ15|Decision-time and accuracy endpoints|Participants and powered comparison|
|RQ16|384 paired model responses on 48 cases|Sealed cases and family-level comparison|
|RQ17|Majority error increased from 10.4% to 20% with known copies|Empirical source genealogy|
|RQ18|480 concealed cases missed earlier. Seven-word shared passage control now flags text reuse|Independent concealed-origin labels and false-positive measurement|
|RQ19|Simulated age versus persistence comparison|Estimate rates from dated observations|
|RQ20|32 tuned language examples passed|New translations judged blind by bilingual readers|
|RQ21|Five misleading quotes held in controlled examples|Independent entailment test|
|RQ22|Five votes answered only 3 of 48 cases|Preregistered risk and coverage thresholds|
|RQ23|Shared-error calculation and synthetic sensor overlap|Aligned observations with separate ground truth|
|RQ24|Duplicate sensitivity and quotation checks|Previously unseen misleading evidence|
|RQ25|Digest mutations, signed local export and replay|External replication and trusted time|
|RQ26|Counterbalanced uncertainty-display design|Participants comparing point and interval displays|
|RQ27|Neutral and persuasive conditions plus harmful switches|Participants and ethics review|
|RQ28|Single and competing hypothesis design|Participants and blinded decision assessment|
|RQ29|Idealized value of measurement and scenario loss|Observed costs and utilities|
|RQ30|Age simulation and in-tab expiration check|Prospective decision reversals and outcome log|

## Engineering acceptance

|Area|What passed|What remains|
|---|---|---|
|P0 collection|[Production run](https://github.com/Scoston/AI-DFIR/actions/runs/52782301221) collected and published. Eight corrupted checkpoint fixtures rejected. Windows count each observation period once.|At 15:36:09 UTC 28 of 85 complete windows had a heartbeat. Five gaps exceeded one hour, maximum 127 minutes. SEC remained on HTTP 403 cooldown. Distinct slot coverage measures collector activity only. January 28 evaluation has not elapsed.|
|P0 redundancy|[Three-runner replay](https://github.com/Scoston/AI-DFIR/actions/runs/52782652352) verified 100,000 rows. Standby conflict, scoped credential and denial tests passed. The local SQLite queue recovered an expired lease and rejected the old worker.|Separate always-on host, independent alarm path, service credentials, shared production queue and storage, provider quotas, schema monitoring across all feeds, restore timing and deployment audit.|
|P1 models|Pilot, error correlations, threshold analysis, descriptive block bootstrap, prior drift and cost simulations.|Independent bank, controlled decoding comparison, prospective forecasts, monitored drift, general dependency inference, calibrated decision rules and separate AI auditor.|
|P1 decision review|Decision brief, separate source and claim ratings, alternative stance, seven-word overlap, reassessment timer, reversal, dissent, gap and source-removal fields. Scenario uses supplied independent likelihood ratios and suppresses output during a hold.|Validated ratings, managed assignment and gap tracking, origin verification, multilingual entity resolution, longitudinal narrative and media reuse, analyst trials. Quotes without shared words can still depend on one source.|
|P2 sensors|Local array tests for radar ratio, Landsat NDVI, QA mask, seasonal median and image alignment. Synthetic ADS-B and AIS track checks for time order, speed, gaps and spatial overlap.|Real sensor calibration, long baselines, verified live aircraft histories and AIS coverage, cloud and season validation, independent change labels.|
|P2 custody|Local Ed25519 export verification, anchored history, retention, hold, role and tenant checks, basic redaction, backup replay and C2PA lab tests.|External timestamping, immutable hosted storage, identity provider, key custody, legal-hold administration, broader privacy tests, AI shutdown controls and independent security review.|

## Reproduction

Use Node 24, Python 3.12, NumPy, SciPy, Pillow, cryptography, c2pa-python 0.39.2 and Playwright with Chromium. Run from tools/tracefield. The image directory follows [the earlier sample loader](../study50/imagery.py). The queue and custody library expects an externally authenticated caller and a separately secured head digest. It is an offline prototype. Never place private evidence in the public deployment.

```sh
python study63/score.py
python study63/sensors.py "$BIT_CD_DIR"
python -m unittest study63.test_store study50.test_receipts study50.test_vault study60.test_metrics study60.test_journal
python study50/media.py
python -m study50.participants
python study63/behavior.py
python study63/ui.py
node study63/review.cjs
node study60/test.cjs
node study60/check62.cjs
node ops/resilience-test.mjs
node ops/standby-test.mjs
node ops/timing-test.mjs
node ops/contact-test.mjs
node ops/check.mjs
node ops/events.mjs
```

The two human-study rehearsals contain only imposed controls. Before enrollment obtain a research ethics determination, consent, an effect-size-based sample size, independent labels, a sealed allocation and a preregistered analysis. Use separate events across trial arms. Report timeouts, incorrect decisions, harmful switches and confidence alongside coverage with case and participant effects. No behavioral result can be inferred from the design checks.
