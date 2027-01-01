# TraceField 7.0 — Does a valid label mean a correct answer?

Stephen Coston · 30 December 2026 · https://doi.org/10.5281/zenodo.25812192

## Paired exploratory experiment

We reused the archived 6.3 outputs (https://doi.org/10.5281/zenodo.25798414) and ran the same eight local GGUF checkpoints again. Only four labels were allowed by the new grammar. Each model received the first 48 frozen English prompts from a 2,400-item synthetic generator with twelve balanced four-case blocks. The key follows the exact requested hour. Neither earlier observations nor a majority can resolve contradictory reports at that hour. No human participants or operational case records were used.

| Measure | Original | Grammar |
|---|---:|---:|
| Valid output |255/384|384/384|
| Correct across all attempts |86/384|131/384|
| Correct among valid |86/255|131/384|
| Missing evidence called open or closed |60/96|79/96|
| Conflict called open or closed |64/96|84/96|
| Correct conflict |0/96|1/96|
| Correct unknown |5/96|13/96|

All-attempt accuracy rose 11.72 percentage points. A descriptive 95% percentile interval from 10,000 paired block resamples was 10.16 to 13.54 points, conditional on this template and these models. Of 129 invalid outputs, 41 became correct and 88 became valid errors. Eight previously valid responses changed, with a net gain of four. The valid-only denominators differ. No causal improvement in reasoning follows. A constant label earns 25% here. The 384 outputs share prompts and model ancestry. Generalization requires unseen templates, languages and independent labels.

## Voting and deferral

We discarded invalid ballots and withheld ties. For the family comparison each of Qwen, SmolLM2 and Llama contributes one unique plurality or abstains. We ranked by winning count then case ID, taking the smaller answered count for equal coverage. Original raw versus family voting scored 19 versus 17 correct at 39 cases each. With grammar the counts were 23 versus 18 at 44 each. Selected cases can differ. Equal family weighting did not help here.

At four constrained votes, 23 were right, 21 wrong and four held. At five, 15 were right, four wrong and 29 held. At six, seven were right, none wrong and 41 held. If an error costs one and a hold costs c, losses are 21 + 4c, 4 + 29c and 41c. Among these rules six wins below one third, five between one third and 0.68, four above 0.68. Ties occur at the boundaries. No real costs were measured.

## Reproduction and scope

Run python study70/score.py from the unpacked root with Python 3.11+ to recompute results.json. Threshold arrays contain correct, wrong and held counts. Run node study70/test.cjs for decision review checks. To rerun inference in a separate copy move the eight study70 JSONL files out first. Use llama-cpp-python 0.3.38 and python study70/constrain.py followed by paths to the eight matching weights identified by both weights.json files. Seed 630001, temperature zero, context 512, eight generated tokens, three threads. Model weights excluded. The baseline contains normalized answers only. A comparison across runs can include runtime effects.

The review checks use a narrow status grammar and declared metadata. They cannot authenticate evidence. Review release status separately in STATUS.md. Design references include [ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf), [NIST AI RMF](https://doi.org/10.6028/NIST.AI.100-1), [C2PA](https://c2pa.org/specifications/) and [risk and coverage](https://proceedings.mlr.press/v97/geifman19a.html). No certification is implied.

Report, synthetic data and results CC BY 4.0. Code Apache 2.0.
