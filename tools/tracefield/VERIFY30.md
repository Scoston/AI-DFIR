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
