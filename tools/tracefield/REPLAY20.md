# TraceField 2.0 — Does import order change a historical assessment? A 240-case synthetic replay benchmark

Stephen Coston · 28 December 2026 · Technical report · [DOI 10.5281/zenodo.25736314](https://doi.org/10.5281/zenodo.25736314)

## Question and result

Two equally recent observations can disagree. Can a replay system preserve the set of eligible status values when an analyst changes the order of the input? A comparator selecting the last eligible row at the latest collection time changed answers in **25 of 240 cases** when reversed. The updated engine changed none. It agreed with the reference status set in 240/240 cases in the generated order and 240/240 in reverse. The two runs used the same cases.

Forty-two cases returned no eligible statuses. Twenty-six returned more than one distinct status. In the remaining 172 cases there was one distinct status. A comparator constrained to one value cannot return the full set on any of the 26 conflicting cases. In one of those 26, both ends of the tie produced the same value despite disagreement inside the tie. Testing order invariance alone would have missed it.

## Method

This exploratory engineering test was developed alongside the software. No participants, production records or external laboratory were involved. The script generates 240 single-link cases using Python seed 2048. Each has two through eight shuffled reports. Status is drawn uniformly from open, closed and limited. All times are integer seconds relative to a common epoch. Collection spans 2–8 and ingestion adds 0–4 seconds. Effective start spans 0–3, with duration 1–7. Each case queries a collection cutoff of 4–10, effective time of 1–6 and ingestion cutoff of 5–12. Draws use inclusive discrete bounds.

For a fixed query, require collection and ingestion on or before their respective limits and effective start at or before the target with end strictly after it. Among eligible observations retain all distinct text values at the maximum collection time. With no eligible rows, return an empty set. Compare sorted sets by exact equality. The JavaScript ledger is the implementation under test. A Python filter and maximum implement the same specification separately. A last-arrival comparator applies identical eligibility criteria before tie breaking. This comparator isolates one rule and does not reproduce every behavior of an earlier release.

The earlier [TraceField pilot](https://doi.org/10.5281/zenodo.25734549) tested retention using a different task. These results should not be interpreted as a change in real-world investigative accuracy. The benchmark does not measure truth, analyst performance, ingestion clock trust, sensitivity to every permutation, entity resolution or translation quality. The shared specification and author can create common-mode errors. No formal inference to a population is intended.

## Replication

Use Python 3.12 and Node 24 on PATH. No dependency installation is needed for the replay package. From the extracted directory:

~~~sh
python lab20.py verify
python lab20.py run cases.json submission.json
python lab20.py score cases.json submission.json
~~~

Compare the case and submission digests against RESULTS20.json. The fixed packet uses seconds, while the JavaScript adapter converts them to ISO strings. Files are written only to unused paths. For a new challenge use python lab20.py prepare new.json. Keep the scorer with the coordinator for an independent evaluation, provide the packet and interface specification to the laboratory, lock its response and hash before revealing expected sets, then score it. A submission is a JSON object with the case packet digest in input and an ordered array of sorted unique status arrays in answers. The reference code is public, so procedural separation and independent recruitment are necessary to claim blinding.

## Reuse

The report, synthetic cases and results are released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The replication code remains under the Apache License 2.0 in LICENSE.txt. Credit Stephen Coston, the report title and DOI. [Source repository](https://github.com/Scoston/AI-DFIR/tree/feature/tracefield/tools/tracefield).
