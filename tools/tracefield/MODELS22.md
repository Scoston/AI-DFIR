# TraceField · Historical evidence and classifier errors

Stephen Coston · 28 December 2026 · Exploratory software experiment · No human subjects or external model calls in these runs.

## Question

When multiple revisions of a report are present, how often does a classifier give a definite answer that the evidence policy does not support? Does enforcing the time and version policy before feature extraction change that result?

## Design

The frozen trial classifier and three additional classifiers use the same 512 synthetic training examples, four features and label policy. The generator in trial.cjs uses a fixed UTC cutoff at noon May 12, 2026. Inclusion requires collection and ingestion by noon and effective start ≤ noon < end. The latest eligible collection per link wins, with ties retained. Any remaining disagreement is conflict. Otherwise two or more distinct origins must agree to declare open or closed. Other cases are insufficient. JavaScript and Python independently implement this same policy. No human adjudicator established truth.

The 240 base cases use the shared generator. The 240 revision cases require an A record and insert one or two older opposite-status versions of it. The banks use separate deterministic seeds and reject duplicate report sets, ignoring row order and site IDs, across training and test data. Templates and feature vectors recur. These are distinct case mixes. Between-bank differences cannot isolate a causal effect. Within each bank each model receives the same cases in both passes.

Inputs are eligible row count, eligible closed count, eligible origin count and total rows divided by ten. The raw pass applies time filters to the first three features but keeps superseded versions. The original 11-neighbor classifier uses Euclidean distance, stable training order and fixed class order for ties. Additional models use scikit-learn 1.8.0 defaults except logistic regression max_iter 2000, decision tree max_depth 5, random forest 100 trees max_depth 6 with one worker and both tree methods seeded at 22. No validation tuning. A separate deterministic policy applies the production replay, source families and disagreement rule.

After inspecting raw results we added a **post-hoc sensitivity analysis**. Production Evidence.replay filtered time and superseded versions before all four features, including total rows, were recomputed. The original fitted models stayed frozen. This changes several inputs together and does not isolate one feature. The classifier in the proposed human study stays unchanged.

## Results

| Model | Base correct before → after | Revisions correct before → after | Unsupported definite calls on revisions before → after | Revision errors fixed / new |
| --- | --- | --- | --- | --- |
| 11-neighbor | 213 → 231 | 123 → 235 | 69 → 0 | 115 / 3 |
| Logistic regression | 221 → 221 | 133 → 213 | 41 → 0 | 87 / 7 |
| Decision tree | 221 → 231 | 143 → 235 | 23 → 0 | 95 / 3 |
| Random forest | 219 → 240 | 151 → 240 | 42 → 0 | 89 / 0 |

Each accuracy denominator is 240. The unsupported-call denominator is 128 cases requiring conflict or insufficient on revisions, 131 on base. All raw and replayed models had zero unsupported calls on base. Remaining mistakes include confusion between conflict and insufficient. The deterministic policy matched 480 of 480 reference labels. It implements the definition used to score these cases. Neither perfect agreement nor zero unsupported calls establishes safety on new data. The two-pass design was exploratory. External replication, native-language evaluation, real evidence and independent reviewer performance remain open.

[Machine-readable results](MODELS22.json) contain row-true, column-predicted matrices in label order, macro F1 (mean per-class F1, absent classes scored zero), counts and paired changes. A fixed script produces the same results without network access. See [scikit-learn guidance](https://scikit-learn.org/stable/common_pitfalls.html) and [NIST AI RMF measurement](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/).

## Reproduce

Use Node 24.24, Python 3.12 and a fresh environment in tools/tracefield.

~~~sh
python -m pip install numpy==2.3.5 scipy==1.17.0 scikit-learn==1.8.0 threadpoolctl==3.6.0
python compare22.py verify
python compare22.py run
python -m unittest test_compare22
node review22-test.cjs
~~~

## Separate language-model evaluation

No language model has been scored here. Export the 480 public synthetic prompts without the answer key. Use one case per fresh session, the supplied instruction and reports only. Keep the model and version fixed, turn off tools, freeze decoding settings and log the date, provider, refusal, malformed output, failures and raw response. No retries based on correctness. Archive failed runs separately and report coverage. The strict scorer rejects incomplete or malformed files. Public test exposure prevents a claim of contamination-free evaluation.

~~~sh
python compare22.py export > prompts.json
python compare22.py score first.json second.json
~~~

Each file contains the exact packet digest, nonempty model, version and settings strings and one response per ID. Accepted answers are open, closed, conflict or insufficient. Freeze both files and retain independent checksums before scoring. The example is abbreviated.

~~~json
{"model":"provider/model","version":"snapshot","settings":"date and decoding parameters","packetDigest":"from export","responses":[{"id":"B001","answer":"conflict"}]}
~~~

Do not use participant data. The scorer checks structure and digests but cannot attest who ran the models.

## Local automation

llm22.py collects the public benchmark only from an already running localhost server supporting OpenAI-compatible chat completions. It does not install weights, manage credentials or call cloud providers. Use a server configured for local inference with no external forwarding. Pin two or more loaded models by their exact IDs and record the corresponding version or artifact digest. Example configuration shape for models.json follows.

~~~json
[{"model":"first-local-id","version":"first-pinned-version"},{"model":"second-local-id","version":"second-pinned-version"}]
~~~

~~~sh
python llm22.py models.json "$HOME/tf-model-run" --port 1234
python compare22.py score "$HOME/tf-model-run/model-0.json" "$HOME/tf-model-run/model-1.json"
~~~

The collector rotates order by case, starts a fresh two-message request, logs attempts and rejects model ID changes, refusals, truncation and malformed labels. The server must return the requested model ID and finish_reason stop. Keep the run plan, raw log and coverage report. Verify version pins independently because an ID does not establish model identity. Inspect failures and disclose all coverage before reporting accuracy. Do not discard incomplete models silently. The software test uses two scripted response fixtures and no model weights.
