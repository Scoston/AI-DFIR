# TraceField 6.3 — How much evidence survives a vote threshold?

Stephen Coston · 30 December 2026 · Exploratory technical report · CC BY 4.0

## Question and main finding

What fraction of time-specific status questions can an ensemble answer correctly as the minimum vote count rises? A five-vote rule answered only 3 of 48 cases. All three answers matched the key. That is too little coverage to establish reliability. A four-vote rule answered 15, with 11 correct and 4 wrong. A three-vote rule answered 39, with 19 correct and 20 wrong.

## Design

We generated 600 four-case blocks from a single English template with shuffled times and labels. Each block contains one example of each status (open, closed, conflict, unknown). The case generator and ordered bank digest were saved before inference. The 2,400 prompts are distinct strings. They are related synthetic examples, with no independent adjudication or preregistration. A rule that reads only matching timestamps reproduced the key on all 2,400. This is a generator consistency check. The first 12 blocks were used for inference. The remaining 2,352 were not submitted to the models.

Eight locally executed quantized checkpoints from three model families each received the same 48 prompts via llama-cpp-python 0.3.38, temperature zero, seed 630001, 512-token context and at most eight new tokens. The initial four were followed by four additional checkpoints. Outputs were stripped of surrounding whitespace and lowercased. Any response other than one allowed word counted as an error and cast no vote. Invalid outputs are recorded as invalid. Ties and insufficient votes led to deferral. There were no human participants.

## Individual performance

|Checkpoint|Correct / 48|Invalid / 48|
|---|---:|---:|
|Llama-3.2-1B-Instruct-Q4_K_M|15|5|
|Qwen2-0.5B-Instruct-Q4_K_M|13|0|
|Qwen3-0.6B-Q8_0|0|48|
|SmolLM2-1.7B-Instruct-Q4_K_M|21|1|
|SmolLM2-135M-Instruct-Q4_K_M|0|48|
|SmolLM2-360M-Instruct-Q4_K_M|7|27|
|qwen2.5-0.5b-instruct-q4_k_m|12|0|
|qwen2.5-1.5b-instruct-q4_k_m|18|0|

Overall, 86 of 384 responses matched the key (22.4%). Of the 255 valid responses, 86 matched (33.7%). A constant legal label scores 25% on these balanced cases. Two checkpoints had no valid answer. In particular, Qwen3 started generating a reasoning preamble under the short output budget. This protocol measures formatting and task performance together. Model-specific decoding changes could change the findings. The 384 observations are paired, not 384 independent cases.

Resampling 12 four-case blocks with replacement 10,000 times while keeping all model outputs together yielded a descriptive 95% percentile interval of 19.8% to 24.7% for mean accuracy across these models and this generator. It cannot establish performance on other tasks. The results table includes pairwise error correlations with undefined values for constant errors.

## Voting

|Minimum votes|Correct|Wrong|Deferred|
|---|---:|---:|---:|
|1|19|20|9|
|2|19|20|9|
|3|19|20|9|
|4|11|4|33|
|5|3|0|45|
|6|0|0|48|
|7|0|0|48|
|8|0|0|48|

These thresholds were explored on the same cases. No threshold is approved for automated decisions. A future evaluation should reserve independent events and compare constrained and unconstrained generation, response budgets, family weighting and simple rules at matched coverage. The prior study used different cases and models and is unsuitable for direct comparison.

## Reproduction and scope

The archive includes the ordered generator digest, all prompts and keys, normalized responses, weight identifiers and quantitative results. For code see https://github.com/Scoston/AI-DFIR/tree/feature/tracefield/tools/tracefield/study63 . From tools/tracefield run python study63/score.py with Python 3.12 and NumPy. See bank.py for inference and weights.json plus validation40/weights.json for model revisions. Model files are excluded. Code is separately licensed under Apache 2.0. Earlier supplement https://doi.org/10.5281/zenodo.25796844 .
