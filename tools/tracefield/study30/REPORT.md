# TraceField 3.0 · Evidence dependence and decision sensitivity

Stephen Coston · 28 December 2026 ET · Exploratory software study

## Method

Run node study30/run.cjs from the release root with Node 24. Compare the frozen pre-v3 assessment from GitHub Scoston/AI-DFIR f3a33a483d82cc9b059d4cf9222fe384a04ff3b4 against the shipped v3 engine, with the same fixed time, inputs, 40 invented outcomes and forecast of 0.9. Each row uses 100 paired identifiers alternating open and closed. These are repeated structural templates, not independent observations. No population inference, random sampling, analyst participation or model calls. Eligibility is defined by the fixture author. A positive means the engine leans toward the requested claim. Withholding is not proof of falsity.

## Positive decisions out of 100 per condition

Condition | Eligible | Earlier | v3
---|---|---:|---:
Independent control | yes | 100 | 100
Unrelated 0 | no | 0 | 0
Unrelated 1 | no | 100 | 0
Unrelated 2 | no | 100 | 0
Unrelated 5 | no | 100 | 0
Unrelated 10 | no | 100 | 0
Unrelated 20 | no | 100 | 0
Duplicate original | no | 100 | 0
Duplicate link | no | 0 | 0
Duplicate digest | no | 0 | 0
Duplicate hidden | no | 100 | 100
Duplicate unverified | no | 100 | 0
Offset -60 | no | 100 | 0
Offset -5 | no | 100 | 0
Offset -1 | no | 100 | 0
Offset 0 | yes | 100 | 100
Offset 1 | no | 100 | 0
Offset 5 | no | 100 | 0
Offset 60 | no | 100 | 0
Alias conflict | no | 100 | 0

1. One unrelated dispatch was sufficient to change the earlier decision. No tested amount up to 20 changed v3. The independent control remained positive.
2. Shared links and hashes were already recognized. Shared original identifiers now join translations. Missing independence documentation now blocks release. Concealing the dependency while falsely affirming independence fooled both engines every time. Without provenance, identical visible inputs can represent different underlying realities.
3. Offset is in minutes for the second point observation relative to noon UTC. One minute in either direction was enough to withhold under exact matching. The alias conflict adds an opposing value at 12:00 against noon. This tests a time rule, not a fitted decay rate.
4. Secondary analysis of the first responses in [the archived pilot](https://doi.org/10.5281/zenodo.25737430) found 2 incorrect labels among 72 valid answers across 24 shared cases. The remaining 24 slots were unclassified. Assuming every initial judgment was correct, hypothetical adoption of wrong suggestions at 0%, 25%, 50% and 100% gives expected harmful switches of 0, 0.5, 1, 2. No human switching rate is observed. Measure paired initial and final decisions in a reviewed human study.
5. Hypothetical total cost across 2000 constructed decisions, including positive controls. Assume each ineligible release incurs the scenario cost even if the underlying claim happens to be true, every abstention costs $100 to review and eligible releases cost zero. No measured savings. Frequencies reflect test design only.

Cost per unsupported release | Earlier | v3
---|---:|---:
250 | 405000 | 195000
2500 | 3780000 | 420000
25000 | 37530000 | 2670000

## Limits and reuse

The same team designed the rules and cases. Correct tagging, perfect review and synchronized clocks are assumptions. Vary prevalence, origin concealment, tag errors and review delays before transfer. Replicate on unseen events with independent adjudication. Synthetic report and tables CC BY 4.0, attribution Stephen Coston. Code Apache 2.0 per LICENSE.txt. Pilot data attributed above. No sensitive case data.
