# TraceField 6.0 — When three models agree
## A retrospective 32-case replay and controlled evidence checks
Stephen Coston · 29 December 2026

### Research question
Does requiring more matching votes reduce mistakes enough to justify the cases left unanswered? In these archived outputs, every valid answer was “open.” Three matching votes still yielded 16 errors among 24 decisions. Agreement alone gave no evidence of independent confirmation.

### Design
This exploratory reanalysis uses the [archived pilot](https://github.com/Scoston/AI-DFIR/tree/d29b3717f62371e9054affe01dcf2f369e18d3ee/tools/tracefield/study50) following [TraceField 4.0](https://doi.org/10.5281/zenodo.25760468). The pilot sampled four cases per label from each of two synthetic banks after excluding the previous sample, using seed 509. It used prepared prompts, quantized local checkpoints, temperature zero and a 24-token output limit. This release scores existing responses. No models or participants were recruited for a new trial.

labels.json records the reference label and normalized responses for every case. Invalid responses count as individual errors and contribute no vote. A case is answered if at least k valid votes match. There were no ties. Coverage is answered cases divided by 32. Conditional error is mistakes divided by answered cases. Pearson correlations compare binary error indicators on all 32 cases.

### Results
Llama 3.2 1B and Qwen 2.5 0.5B each gave 32 valid responses, eight correct. SmolLM2 360M gave 24 valid responses, eight correct. SmolLM2 135M gave no valid responses. Across 128 archived outputs, 88 were valid and 24 correct. Each pair among the three varying error vectors had correlation 1.0. Each comparison involving the constant vector was undefined.

|Minimum matching votes|Answered|Coverage|Errors|Conditional error|
|---|---:|---:|---:|---:|
|1|32|100%|24|75%|
|2|32|100%|24|75%|
|3|24|75%|16|66.7%|
|4|0|0%|0|Undefined|

Always choosing open gives 8/32 correct. The third vote removed eight errors by abstention and added no correct decisions. The same constant prediction on the selected subset gives the same score. Treating the 128 outputs as independent would exaggerate sample size.

### What the evidence checks can detect
The companion script varies a vessel number across 500 repetitions per condition. TraceField held all 500 examples in each of four conditions involving a shared declared origin, copied document, opposing stance or expired record. It held zero controls and zero concealed-dependence examples. The latter two have identical observable inputs by design. The exercise demonstrates a missing-information limit. It does not estimate prevalence or naturalistic sensitivity. Timing varies by machine.

### Limits and next test
Shared prompts, synthetic selection, restricted outputs and small models may all contribute to the collapse. Correlation cannot separate these explanations. Do not infer vendor performance, field reliability or human benefit. Freeze a fresh independent case set, randomize prompt variants and compare coverage at matched error costs before adopting any threshold.

### Reproduction and rights
From the extracted root, run Python 3.11+ with assertions enabled via python study60/replay.py and Node 20+ via node study60/stress.cjs. The latter rewrites stress.json with new timings. Verify SHA256SUMS before running. The package reproduces scoring and rule checks from normalized labels. Original text and tables © Stephen Coston, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Source code is licensed under Apache 2.0 (LICENSE.txt). No model weights are included.
