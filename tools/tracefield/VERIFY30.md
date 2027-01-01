# TraceField v3.0 | Publication and supplemental checks

29 December 2026 · Stephen Coston

[Published report and replication archive](https://doi.org/10.5281/zenodo.25738164) · [Zenodo record](https://zenodo.org/records/25738164) · [Live research page](https://scoston.github.io/AI-DFIR/#v3)

The report and synthetic tables are CC BY 4.0. Source code retains Apache 2.0. The archive fixes the original study. The checks below are subsequent software work in GitHub. They do not modify the DOI study or establish outside replication.

## Archive verification

Download TraceField-v3.zip from the record. The published MD5 is 43d29ccf59b5ad09373a3ab1737b93c3. The byte-identical release rebuild has SHA-256 194268d2bb91a4e77af74f285bc886fb3718fde440937cbedb3d6cab90f1ece6. Extract the archive in a new directory, verify SHA256SUMS, and run node study30/run.cjs --verify there with Node 24.

From tools/tracefield, run python -B followup30.py /path/to/TraceField-v3.zip to check the ZIP, each file digest, all 2,000 condition and identifier combinations, decision counts and three cost scenarios with a separate Python implementation. This also reruns the supplementary analysis against followup30.json.

## Follow-up on hidden dependence

The 100 hidden-dependency failures in the original experiment motivated a separate review screen. A shared upstream source can remain invisible. Looking at language may surface leads but can also make analysts question truly independent reporting.

We recreated the earlier 400 held-out synthetic pairs and extended the generator from study.py using the next 4,000 pairs in the same random sequence (seed 2718). Half were assigned repeat status. Each pair has two different reported origins. URL sharing, verbatim wording and bulletin attribution occur with label-dependent probabilities. These assumptions favor the rules, so the numbers cannot be transferred to field reports. No additional labels came from outside reviewers.

Pair class | Graph already linked | Newly flagged for review | Still separate without a signal
---|---:|---:|---:
Earlier 200 repeats | 132 | 52 | 16
Earlier 200 independent | 40 | 39 | 121
Additional 2,000 repeats | 1,341 | 544 | 115
Additional 2,000 independent | 348 | 461 | 1,191

Among 1,005 additional review flags, 544 were assigned repeats (54.1%). The 461 independent pairs represent review burden. A link represents common evidence, which can occur even between independent publishers. The added screen never rejects a source or changes a recorded decision. Lack of a flag does not verify independence.

In Research lab, copy an assessment and compare scenarios. The dependencyReview field examines up to 5,000 pairs across different graph families. Record numbers start at 1. A truncated result means some pairs remain unchecked. Inspect the named records and original reporting before changing any evidence tags.

## Research and deployment checks

- Run npm test for application regressions. gateway30-test.cjs uses temporary signed identities, a local gateway configuration and a disposable database. It checks different cases, origins, self-approval, concurrent approval, reader permissions and persistence over restart with two batches of 64 requests. This checks behavior at a fixed workload, not maximum throughput or a production tenant.
- Run node drill.cjs for backup and restore, and node trial.cjs rehearse with a new private output directory for 30 scripted packets and 720 responses. No human outcomes were collected.
- Run python -B -m unittest test_v3 to exercise all 19,200 scheduled requests with a fixed test double. Score a real run separately using python -B benchmark30.py --score /private/results.jsonl. The scorer checks the case, family, version consistency, request fingerprint, schedule and duplicate rows. Fingerprints cannot authenticate the provider. Review proxy logs separately.
- The paired model scorer counts invalid or failed calls as incorrect and retains valid counts. It compares prepared minus raw accuracy with five matched repeats per case, resampling 480 cases with replacement 2,000 times within each model. It reports the central 95% bootstrap interval for this case mixture. The interval does not capture provider drift, benchmark contamination or differences in real-world case prevalence. The scripted constant-response control produced zero paired change for every family.
- No live four-provider results, external replication, real tenant sign-off or human decisions are claimed. Keep private response files, secrets and analyst records outside the public repository.

## Post-publication sensitivity checks

Run `node sensitivity30.cjs > grid.csv` from tools/tracefield. The [script](sensitivity30.cjs) checks 108 combinations with 1,000 deterministic pairs per combination. These are regression cases. They reuse the original fixture structure and do not provide independent statistical observations. The archived DOI release remains unchanged.

- We varied the duplicate share across 0%, 10%, 50% and 100%. Among duplicates, the fraction without a visible common identifier and the fraction incorrectly tagged independent were each 0%, 50% or 100%. We crossed those factors evenly in blocks of four. All other approval conditions were satisfied.
- We evaluated at the initial time, exactly at the 60-minute deadline and one minute after it. Before expiry, a duplicate received a positive assessment only when both the common identifier was missing and independence was incorrectly affirmed. With 100 duplicates among 1,000 pairs, 50% concealment and 50% incorrect affirmation, 25 duplicates and 900 independent pairs received positive assessments. The other 75 pairs prompted abstention. Correlated errors could change that overlap.
- At and after expiry all 72,000 assessments abstained, including independent controls. This tests deadline enforcement only. Real review latency and downstream costs remain unknown.

The benchmark scorer now rejects duplicate JSON keys, noninteger repeat indices, unpinned latest labels, malformed response digests and inconsistent error records. The new synthetic positive control marks every raw call as failed and supplies the reference label for every prepared call. All four simulated families yielded the expected +1 accuracy difference with failures retained in the denominator. This is a scorer test only. A digest format check cannot verify which provider generated an answer.

The local rerun passed all 20 npm test scripts, four Python benchmark tests, verification of the 2,000 paired runs and the 4,400-pair dependency check. The restore drill completed 24 reads before backup and 24 after restore. The scripted rehearsal reported 720 responses across 30 packets with zero replay rule mismatches.
