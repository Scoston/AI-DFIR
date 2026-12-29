# TraceField 5.0 research preview | When agreement fails

29 December 2026 · Subsequent work outside the [frozen v4.0 archive](https://doi.org/10.5281/zenodo.25760468). Code Apache 2.0. Original study text and synthetic results CC BY 4.0. Third-party data and models remain subject to their own terms. No new DOI or independent replication is claimed.

[Evidence review](https://tracefield.stephencoston27.chatgpt.site/assurance.html) · [Workbench](https://tracefield.stephencoston27.chatgpt.site/) · [Feed status](https://tracefield.stephencoston27.chatgpt.site/health.html) · [Computed results](results.json) · [Methods and source code](run.cjs)

## Decision

Keep model recommendations advisory. Four small local checkpoints faced the same 32 previously excluded cases. Three votes agreed on 24 cases and were wrong on 16. Every valid response selected “open”. A rule that withholds concentrated batches caught this failure while also withholding all 24 correct individual answers. This is a useful warning for a balanced test and a poor substitute for evidence review.

The standalone page opens a synthetic harbor case. Two reports trace to one acquisition family. Inspect the shared link, then change the second originalId in the exercise and run again. The result can only advance to peer review. Use the download link for a self-contained offline copy. Clear the case before leaving a shared device. The main Reliability panel applies the additional review to its draft. The frozen v4 scoring engine is unchanged.

## Twelve research questions

Exploratory software work, no preregistration, no field accuracy estimates. The developer tested the same implementation. These results describe the exact samples below.

| ID | Method and measured outcome | Limit |
|---|---|---|
| TF-501 | Two controlled reports. Verified common ID, translation, citation, syndication, matching digest and missing acquisition details each cause a hold. The independent control and concealed origin both reached peer review. | Invisible dependence remains unresolved. Input attestations require separate verification. |
| TF-502 | 100 seeded trajectories of 180 daily outcomes. Accuracy changed from .90 to .35 after 90 days. Over 9,000 later predictions, mean squared probability error fell from .5239 for fixed .90 to .2946 for a 30-day half-life with a uniform prior. There were 1,926 decline flags. | Oracle change mechanism. Correlated repeated observations. The adaptive rule was not compared with all alternatives. |
| TF-503 | Of 354 aligned proxy examples, 349 records formed 91 multilingual groups using known English IDs. Grouping recovered all 91. [Language results](languages.json). | Known alignment measures grouping, not discovery. The extra context cues left proxy coverage at 167/354. Russian coverage was 26/110, Chinese 0/5. No native-language accuracy claim. |
| TF-504 | The detector flagged four original model batches and the four new batches. Batches with fewer than eight valid outputs or at least 90% in one class are held. A balanced four-label control passed. | Thresholds are engineering defaults. A legitimately skewed batch can trigger the rule. |
| TF-505 | All 12 separate challenges withheld peer-review readiness, including missing quotations, source loss, wrong period, ambiguous entity, contradictory status and unanswered requirements. | A narrow controlled grammar cannot verify arbitrary claims. |
| TF-506 | [Lifecycle checks](../ops/events.mjs) preserve simultaneous events under reversal, suppress duplicates, reject expired and test alerts, handle superseded or cancelled messages and retain state on failed retrieval. | Snapshot polling can miss events between polls. Removal from a provider feed does not certify an all-clear. |
| TF-507 | [11 image pairs](imagery.json), 720,896 pixels. At mean absolute RGB difference ≥45, precision was 15.70%, recall 45.32%, intersection over union 13.20%. 50,268 true positives, 269,919 false positives, 60,646 false negatives. | All available paired masks from the BIT_CD demo, including train and validation examples. Excluded test_113_0256 because its mask was absent. Pixel observations are dependent. No acquisition-date or environmental ground truth. |
| TF-508 | [Run 52578222093](https://github.com/Scoston/AI-DFIR/actions/runs/52578222093) used three distinct runner fingerprints. Two persistent SQLite shards, one million edges, 250,000 origins. Restored after deletion of the disposable test copy, compared every row in both directions, rejected a duplicate and a corrupt shard. | Recovery and reduction test only. No production distributed database or live network partition test. |
| TF-509 | [Four local checkpoints](models.json), 32 cases selected from the existing generated bank excluding the previous 24, balanced eight per label. One prepared request per case per checkpoint, 128 requests. 88 valid, 24 correct. Three-vote rule answered 24, correct 8, wrong 16, abstained 8. | Same generator as prior research. Small local checkpoints share dependencies. No paid endpoint inference. |
| TF-510 | [Held-out batch screening](results.json) flagged all four failed batches. Withholding all 128 outputs removed 104 errors and 24 correct answers, leaving zero coverage. | A retrospective screening test. Prospective discrimination of good and bad batches remains unknown. |
| TF-511 | [Automation-bias rehearsal](rehearsal.json). Synthetic initially correct participants switched to incorrect advice in the injected AI condition. The scorer recovered 120 harmful switches in each time band. | Zero participants. No measured behavioral effect. |
| TF-512 | Same rehearsal, 30 scripted identities, 24 cases each. Each of six cells contained 120 observations. The scorer detected all 120 injected deadline overruns. | The 45 and 180 second budgets are design candidates. No human performance result. |

### Dated imagery and source checks

[NOAA-20 VIIRS comparison](dated.py) used the same NASA GIBS layer, resolution and tile address on 20 and 27 December 2026. The comparison flagged 144,252 of 262,144 pixels (55.0%). The same-scene control flagged zero. Swapping the dates preserved the absolute difference count. No corresponding truth mask was available. Atmosphere, viewing conditions and surface changes can all affect the result. The separate labeled benchmark above measures a different sample.

For authenticated narrow text claims, pass the assessment, private source directory, signed custody40 packets indexed by origin, and independently obtained Ed25519 public keys to study50.receipts.screen. The [test](test_receipts.py) shows a complete local example. A missing key, repeated signer key, wrong signer, clipped quote or changed source must fail. Never obtain trust keys from the packet being verified. A valid signature binds the submitted data to a key. The source can still be mistaken or dependent. The browser offers analyst triage only.

### Checkpoint details

[Inference](infer.py) uses greedy decoding, a 2,048-token context, 24 generated tokens maximum, seed 509, fresh requests and existing prepared evidence. [Rescoring](score.py) checks prompt digests, case order and published model hashes. Invalid answers count as errors. Llama 3.2 1B and Qwen 2.5 0.5B each returned 32 open labels, with eight correct each. SmolLM2 360M returned 24 open labels and eight invalid outputs with eight correct. SmolLM2 135M returned 32 invalid outputs. Repeating a single answer produces 8/32 on this balanced bank. The [raw logs](logs/) contain generated replies and case identifiers. No private evidence was used.

### What remains for participants

Before recruitment obtain the appropriate institutional determination and consent, independent adjudication, a power calculation and a locked analysis plan. Use the [existing protocol](../TRIAL.md) as a starting point. Randomize arm within blocks, counterbalance pressure by case, provide the same incorrect advice on matched assisted trials, record initial answers before exposure and preserve deadline failures in the denominator. Evaluate harmful acceptance conditional on initially correct judgments and wrong advice. For the second question compare final correctness by arm and deadline, including the interaction. Estimate crossed analyst and case effects, include uncertainty and report attrition. The synthetic rehearsal injects different outcomes to exercise scoring. It is unsuitable for estimating effect size.

## Implementation record

Done means a bounded capability was implemented and checked. Partial identifies an unmet acceptance condition. Running requires elapsed time. External identifies a dependency outside this evaluation.

| # | Status | Evidence or remaining condition |
|---|---|---|
| 01 | Done | Individual USGS and NWS transitions plus newly encountered recent SEC filings in [collector](../ops/engine.mjs). Limited to the configured provider windows. |
| 02 | Done | NWS status, effective time, expiry, ends and references checked. Expired signals removed from cached active view. |
| 03 | Done | [Genealogy](../dist/assurance.js) connects declared acquisition, citations, translations, common publishers, original IDs, syndication and exact digests. |
| 04 | Partial | [Offline receipt verification](receipts.py) checks signed manifests against pinned keys, file contents and origin. Browser attestations remain unverified. Concealed origins require independent information. |
| 05 | Done | Concentration and low-validity checks on mixed-label batches. |
| 06 | Partial | Exact whole-file quotation in the offline verifier and controlled-language checks for open/closed claims. Semantic support for free text requires review. |
| 07 | Done | Domain-specific decay and decline checks using the last two ten-outcome windows. A 30-point fall triggers review. |
| 08 | Done | Default 24-hour assessment cutoff, validity windows and chronology. Review freshness policy for each domain. |
| 09 | Partial | Tested [encrypted local vault](vault.py) and separation of public feed summaries. Team storage migration and organizational controls remain open. |
| 10 | Running | [Run history](../MONITOR.md) began on 29 December 2026. Evaluate actual gap distribution and successful polls after 30 days. |
| 11 | Partial | Seven-language proxy rerun and added Russian and Chinese phrase and uncertainty rules. Independent bilingual validation outstanding. |
| 12 | Done | Ambiguous registry candidates cause a hold. Reviewed aliases are required. |
| 13 | Done | Compare open and closed by supporting, opposing and unresolved record. Require an alternative, challenge, response and reconsideration condition. An analyst must judge narrative plausibility. |
| 14 | Done | Recompute the minimum evidence test assuming one shared origin, a halved validity window or removal of sources with limited history. Existing causal sensitivity depends on the stated causal assumptions. |
| 15 | Done | [Persistent temporal edges](graph.py) include observation, expiry and recorded time. Date-cutoff tests passed. |
| 16 | Done | Browser RGB comparison tested with [dated NASA tiles](dated.json) and TF-507 masks. Fixed grid and threshold only. Additional georegistration, cloud masking and physical interpretation remain outside this screen. |
| 17 | Done | [Two transient lab signers](media.py) each yielded Trusted with its own anchor, Valid under the other, Invalid after modification. [Results](media.json). No claims about real signers or depicted events. |
| 18 | Done | Show how removing each family changes the independent count, alongside the existing probability scenarios. |
| 19 | Done | Per-ID Brier score, incorrect and pending forecasts, resolution date and supporting reference checks. A prospective cohort remains open. |
| 20 | Done | Unmet requirements and category gaps block review readiness. |
| 21 | Partial | Tested persistent shards, rollback, integrity and restoration. No production failover or continuous replication. |
| 22 | Done | One million synthetic graph records verified locally and on three runners. |
| 23 | Done | Downloadable [single-file review](../dist/assurance.html) embeds the required scripts and denies network requests. Live feed refresh requires a connection. |
| 24 | Partial | GitHub Actions secrets plus local data-key replacement and removal test. No live provider keys rotated or revoked. |
| 25 | Partial | Signed audit entries, external anchor comparison and truncation rejection tested. Independent custody of the anchor requires deployment. |
| 26 | Partial | Restricted and held exports disabled in Reliability. Vault allows one reviewed aggregate per ID. Other export paths and manual copying remain outside this protection. |
| 27 | External | [19,200-request protocol](../benchmark30.py) requires authorized endpoints, versions and usage budget. The 128 local requests are separate. |
| 28 | External | Reproduction instructions below. Separate GitHub runners do not constitute independent research replication. |
| 29 | External | TF-511 and TF-512 rehearsed. No recruitment or blinded participant results. |
| 30 | Running | Forecast, drift and heartbeat measurements available. Real outcome follow-up and elapsed operational observations needed. |

## Reproduction and handling

From tools/tracefield use Node 24 and Python 3.12. Run in an isolated copy. Some experiments regenerate derived JSON. Store private evidence, system credentials and trust anchors outside the public project. The standalone page performs no identity verification. Operator-supplied reviewer fields and digests are assertions, not authentication. The vault is a separate library for a trusted process. It uses AES-GCM, caller-supplied private keys, an independent peer signature bound to the record and a signed audit sequence. The key holder can read content. Keep reviewer keys separate and retain an independent copy of the final audit anchor. Never expose the module as an unauthenticated endpoint.

~~~sh
npm test
python -B -m study50.score
python -B -m study50.participants
python -B -m unittest study50.test_vault study50.test_receipts
python -B study50/graph.py local
python -B study50/media.py
python -B study50/languages.py /path/to/verified-language-zips
python -B study50/dated.py
python -B study50/imagery.py /path/to/empty-image-cache
node study50/run.cjs --verify
python study50/build.py
~~~

Use cryptography, c2pa-python 0.39.2, Pillow and NumPy for the relevant Python experiments. To regenerate inference with llama-cpp-python 0.3.38, place the four hash-verified files from [the weight manifest](../validation40/weights.json) in an isolated directory and run python -m study50.infer WEIGHTS EMPTY_OUTPUT. Compare to the released logs before rescoring. Keep every failure. No API key is needed for this local test.

## Research references

- [NWS CAP references and update semantics](https://www.weather.gov/media/alert/CAP_v12_guide_03-07-2017.pdf) and [USGS event schema](https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson_detail.php).
- [ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) for alternative explanations and uncertainty. [NIST AI RMF](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) for contextual evaluation. These references imply no certification.
- [C2PA implementation guidance](https://spec.c2pa.org/specifications/specifications/1.3/guidance/_attachments/Guidance.pdf) for trust decisions.
- [BIT_CD demo inputs](https://github.com/justchenhao/BIT_CD/tree/adcd7aea6f234586ffffdd4e9959404f96271711/samples), Chen, Qi and Shi. Only metrics and hashes retained here.
- [Tatoeba](https://tatoeba.org/) via [ManyThings](https://www.manythings.org/anki/). See language metadata for attribution IDs and archive hashes. No translation corpus redistribution.
