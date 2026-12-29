# TraceField decision study | Protocol candidate 1.0

28 December 2026 · Feasibility pilot · No enrollment, registration, ethics determination or human findings.
[Practice](https://tracefield.stephencoston27.chatgpt.site/trial.html) · [Rehearsal output](REHEARSAL.json) · [Prior software replay](https://doi.org/10.5281/zenodo.25736314)

## Review materials

[Institutional review, consent, recruitment, data plan and independent adjudication](study22/) · [Separate classifier comparison](MODELS22.md). The proposed intervention stays fixed. Use [material 06](study22/06-registration.md) for the case review tool. Enrollment remains closed.

## Question and design

In analysts applying the same cutoff and corroboration policy, how does final classification accuracy differ across three review conditions? The estimand is the difference in mean participant accuracy over this fixed set of synthetic cases. Higher is better. The comparison concerns these specific aids and this task. It cannot establish the truth of a real-world report, general AI superiority or performance against a commercial platform.

Recruit 30 adult volunteers with at least six months of intelligence, investigations or incident review experience. Seek two sites with 15 analysts each. Exclude case designers, anyone exposed to the field packets or answer key and direct reports of recruiting managers. Record site and experience band separately under participant codes. Freeze the roster before randomization. Sort by site and then experience, randomize ties privately, and group consecutive triples. One analyst per triple receives each intervention. Preserve the order of people in private/scoring.json when matching packets to roster positions. The random seed stays with the allocator. Never give a participant the directory. A participant receives one individually named HTML file.

Thirty is a feasibility target with ten independent triples. The 720 case responses are repeated measurements. No confirmatory power claim. For planning alone, assuming SD 0.15 in accuracy, a 0.10 difference, 80% power, two-sided family alpha .05 and three Bonferroni-adjusted comparisons, the independent-groups normal approximation gives ceil(2 × (2.394 + 0.842)² × 0.15² / 0.10²) = 48 per group before attrition. Revisit variance, site effects and missingness using pilot estimates before registering a separate confirmatory trial.

## Before recruitment

1. Obtain and document the applicable institutional determination, local permissions, privacy review and voluntary consent process. Do not infer exemption from use of synthetic evidence. Specify investigator and independent contact, withdrawal deadline, compensation, data controller and approved storage. No employment decisions or supervisor access to individual scores.
2. Have two domain reviewers independently solve all field cases from reports alone, blind to the aid outputs. Resolve disagreements with a third reviewer against the rules before opening enrollment. Compare to private/scoring.json. If any label is wrong, correct the generator, version it, repeat QA and issue a new bank before use. Retain agreement counts.
3. Freeze the protocol, code commit, task instructions, bank commitment, analysis, allocation roles and exclusions in a timestamped registry before the first participant. Keep the bank private. Archive any revised protocol separately. A Github commit alone is not a registration.
4. Allocate distinct coordinator, outcome scorer and key custodian roles. Participants see their tools and are blind to reference labels and other responses. Scorers receive only the masked file and analysis code. They may infer condition from patterns. Record guesses and deviations before unmasking. No feedback during field cases.

## Standard briefing

Allow approximately 45–60 minutes with no hard performance deadline. Give everyone the same neutral worked example on paper. At noon, two eligible reports from different origins say open. A third says closed and enters at 13:00. The correct decision is open. Do not train one arm using the public practice page. Record prior practice exposure. Use a supervised offline workstation, no external tools, no collaboration and no interruptions where possible. Permit withdrawal without penalty. Record interruptions separately. Explain that errors, fatigue and perceived evaluation pressure are possible and that no operational action follows.

Each person reviews 24 fictional sites in the same order as the other two members of their block. At 12:00 UTC retain records collected and ingested by noon with start ≤ noon < end. Keep each record ID’s latest eligible collection including ties. Opposing retained values mean conflict. Otherwise at least two distinct origins must agree for open or closed. All remaining cases are insufficient. This policy defines the reference label. Distinct origins are a simulation convention.

Everyone commits a first answer and then records a final answer and confidence from 0 to 100. Subsequent first answers may reflect prior exposure to the aid. Do not treat them as independent unaided controls.

| Condition | Second review |
| --- | --- |
| Unaided | Reinspect the same raw table without assistance. |
| AI-assisted | View one frozen 11-nearest-neighbors suggestion and its vote count. The model uses eligible report count, closed count, unique origin count and scaled total rows. It learns from 512 separately seeded synthetic examples and cannot reliably handle superseded versions. This is a small classifier, not a language model. Similar feature vectors recur by design. |
| TraceField-assisted | Inspect the production replay and family graph output for the same records, including discrepancies. No final status is supplied. |

This compares complete review workflows. The suggestion and evidence display differ in format and information. The artificial case mix and repeated structures limit generalization. Test a specified frozen LLM or real cases only under a separately reviewed protocol.

## Running the study

Use Node 20 or later from the TraceField project. Substitute new private directories on encrypted storage outside the repository and the hosted site. Rehearsal and field directories must remain separate.

```sh
node trial.cjs rehearse "$HOME/tf-dry-run"
node trial-test.cjs
# Only after review and before enrollment
node trial.cjs prepare "$HOME/tf-field" 30
```

The coordinator retains commitment.json independently. Keep private/allocation.json with the key custodian. The coordinator uses the roster order and packet ID in private/scoring.json, then issues the matching file from packets. Each analyst opens it locally and downloads one final JSON file. Closing early loses the session. No upload endpoint exists. Receive files using the approved private channel, verify participant and file custody out of band and place only complete returns in returns/. Archive originals read-only. Do not replace dropouts or open the allocation map in response to scores.

```sh
node trial.cjs audit "$HOME/tf-field"
node trial.cjs lock "$HOME/tf-field"
node trial.cjs masked "$HOME/tf-field"
# After signing the masked analysis, supply the independently retained lock receipt
node trial.cjs reveal "$HOME/tf-field" RECEIPT
```

The scorer can run masked on an isolated directory containing only masked.json with the public software. The lock receipt commits to canonical serialized masked data. Store the receipt and masked analysis in a separate read-only location before reveal. Digests detect changes against a trusted receipt. They cannot authenticate the person, prevent HTML inspection or prove time on task. Keep identifying links separately, restrict access, honor the approved withdrawal policy and delete the roster link after the approved retention period. Proposed default is 90 days after closeout, subject to review. Publish aggregate outputs only after privacy review.

## Prespecified analysis

- Primary outcome is each analyst’s fraction of correct final classifications across 24 tasks. Estimate all three arm differences using equally weighted matched triples. Report proportions and percentage-point differences. Use two-sided within-triple pair swaps conditional on the third arm, exact through 15 triples and otherwise 19,999 seeded draws with plus-one adjustment. Apply Holm correction at .05. Report unadjusted 95% percentile intervals from 5,000 triple resamples. Ten triples give unstable intervals. Treat all pilot comparisons as exploratory.
- Secondary descriptive outcomes include initial accuracy, high-confidence errors (wrong with confidence ≥80%), mean elapsed milliseconds per case, mean Brier loss for confidence in correctness, and decisive answers on conflict or insufficient cases divided by all cases. Report wrong AI uptake among initially correct answers where the suggestion was wrong. A zero denominator means unavailable. Time includes interruptions. Retain outliers and flag deviations.
- Audit checks complete unique packet IDs, order, response domains, mode and local packet integrity. Invalid files are quarantined and documented. Audit after collection closes only. For missing returns, report counts by coded arm and accuracy bounds assigning missing analysts zero or perfect accuracy. No complete-case primary test, unblinding or silent imputation after missing returns. Report feasibility separately. Document deviations prospectively before a new trial.
- Target at least 90% completion, no identity leaks or answer-key disclosure and a functioning lock. Any confidentiality incident pauses collection. Reassess burden and missingness before a larger study.

## Technical rehearsal

30 scripted packets, 10 triples, 24 unique cases and 720 response rows. Zero human participants. Each script picked the first raw status and changed every fifth response starting with case one to insufficient. Every arm followed this identical rule. The three zero differences are a software control. The classifier disagreed with the key on six unique cases. A deterministic application of the decision rules to the TraceField summary disagreed on zero. Neither number measures analyst performance. A separate positive control imposes perfect versus entirely wrong responses and tests detection. Negative checks cover duplicate, incomplete, mismatched, out-of-range, reversed and altered inputs. The scripts simulate returns directly. They do not establish participant usability or reviewer independence.

## Design references

[SPIRIT trial design](https://www.consort-spirit.org/item12-trialdesign) informed advance specification of assignment and masking. [Buçinca et al.](https://arxiv.org/abs/2102.09692) motivated recording an initial decision before advice. [OHRP decision charts](https://www.hhs.gov/ohrp/regulations-and-policy/decision-charts/index.html) support institutional review planning. [Zenodo versioning](https://help.zenodo.org/docs/deposit/manage-versions/) distinguishes updates from separate research objects. The v2 replay DOI remains unchanged. Reserve a separate record for a frozen public protocol or completed study. Never include assignments, identifiable responses or a live answer key.
