# TraceField v4.0 | Follow-up validation

29 December 2026 · [Original six studies](https://doi.org/10.5281/zenodo.25760468) · [Workbench](https://tracefield.stephencoston27.chatgpt.site) · [Research](https://scoston.github.io/AI-DFIR/#v4)

This separate software supplement supersedes the limits of the [initial rehearsal](../extension40/README.md) where measurements are available. The original DOI covers the frozen study. No participants were recruited or evaluated. No model was authorized to release a decision. Code is Apache 2.0 and original report and synthetic results are CC BY 4.0. Third-party models, fixtures and corpus material retain their respective terms.

## 1. Live local inference

Four quantized instruction checkpoints, three model families. CPU inference using llama-cpp-python 0.3.38, embedded chat templates, 2,048-token context, greedy decoding, 12 generated tokens maximum, seed 4040. From the existing 480 synthetic cases, deterministic stratified sampling selected three per bank and reference label (two banks × four labels × three cases). Each model received the same 24 cases twice in shuffled order, once raw and once after filtering on eligibility and latest collection. Only the instruction and report rows were sent. A new conversation was used for each request. Each arm therefore contains six of each label. A constant label gets 6/24. This small balanced pilot cannot estimate real-world prevalence or rank providers.

Checkpoint | Raw valid /24 | Prepared valid /24 | Raw correct /24 | Prepared correct /24
---|---:|---:|---:|---:
[Llama 3.2 1B](Llama-3.2-1B-Instruct-Q4_K_M.jsonl) | 19 | 24 | 4 | 6
[SmolLM2 135M](SmolLM2-135M-Instruct-Q4_K_M.jsonl) | 1 | 2 | 0 | 0
[SmolLM2 360M](SmolLM2-360M-Instruct-Q4_K_M.jsonl) | 7 | 21 | 1 | 6
[Qwen 2.5 0.5B](qwen2.5-0.5b-instruct-q4_k_m.jsonl) | 24 | 24 | 6 | 6

[Scoring details](scores.json) · [Sampling and inference](live.py) · [Independent rescoring](score.py). Valid means the entire answer after trimming and lowercasing equals open, closed, conflict or insufficient. Extra prose, truncated non-label answers and refusals count as incorrect. Gains and losses compare the same cases. The generation limit measures adherence to this short-response contract and can penalize verbose models. Results include the model, file SHA-256, message digest, case ID, raw answer, termination reason and token usage. All prepared cases preserve the raw reference answer. Repeated cases and related checkpoints are dependent observations.

Of 96 requests per arm, 51 raw and 71 prepared answers met the format. Correct classifications totaled 11 and 18 respectively. No checkpoint exceeded the constant-label baseline in either arm. All 122 format-valid answers across all four checkpoints were open, including all 48 Qwen responses. A pipeline that checks only valid labels would accept all 48 responses despite 36 errors. Require a separate check of evidence sufficiency and disagreement. All four [weight hashes](weights.json) matched the published repository metadata.

The original GPT, Claude, Gemini and Llama service protocol requires four authorized endpoints and 19,200 requests. That experiment remains open. These are local checkpoints and a single deterministic pass. No vendor services were called.

## 2. Language coverage and regression

[Tatoeba](https://tatoeba.org/) bilingual archives from [ManyThings](https://www.manythings.org/anki/) provided external text. The [selection script](languages.py) derives a proxy from present-tense English sentences ending in open, closed or shut. It transfers the label to aligned translations, deduplicates case-folded text per language and removes conflicting proxy labels. This tests a suggestion function on complete sentences. It includes everyday objects and ambiguous uses outside port operations. Translation alignment and proxy labels can be wrong. No expert adjudication was performed. Aligned examples share source sentences.

Language | Unique examples | Matched proxy | Abstained | Opposite
---|---:|---:|---:|---:
English | 96 | 72 | 24 | 0
Arabic | 2 | 2 | 0 | 0
German | 69 | 37 | 32 | 0
Spanish | 26 | 10 | 16 | 0
French | 46 | 20 | 26 | 0
Russian | 110 | 26 | 84 | 0
Chinese | 5 | 0 | 5 | 0
Total | 354 | 167 | 187 | 0

The system made a suggestion for 47.2% of inputs. The small Arabic and Chinese samples cannot support accuracy estimates. The Russian abstention rate was 76.4%. Maintain language review and preserve the original source. [Input identifiers, archive hashes and predictions](languages.json) are identical before and after the repair. No copyrighted corpus files are redistributed.

In a separate set of 56 authored port statements, questions, negatives, hypotheticals and historical claims, the earlier version passed 49. Five current statements yielded uncertainty. A German historical statement and an Arabic question yielded present-tense suggestions. Added exact subject handling and uncertainty cues. All 56 now pass. These are regression tests used during development, separate from external performance. [Before](before.json) · [After](after.json)

## 3. Three-host processing

[Run 52558317989](https://github.com/Scoston/AI-DFIR/actions/runs/52558317989) at ff155d09f00c2094b960e347d8a5c1d1e834ab14 passed on GitHub-hosted Ubuntu runners. Two jobs mapped disjoint 50,000-record shards. A third verified digests and reduced the outputs. The test requires three distinct hashed hostname and boot-ID pairs. It checks every record against an expected assignment, reverses shard order and rejects duplicated input. All 100,000 records mapped to the expected 25,000 families. [Job output](hosts.json) · [Test](hosts.cjs) · [Workflow](../../../.github/workflows/tracefield-hosts.yml)

This demonstrates cross-runner correctness on regular synthetic families. Physical machine independence, network partitions, sustained throughput, data skew and recovery from node loss were outside this test. The reducer still holds the full index in memory.

## 4. Content Credentials

The [C2PA reference fixtures](https://github.com/contentauth/c2pa-rs/tree/f7f8d6884f09ce95b4a0fccf617463d7d5b639c5/sdk/tests/fixtures) supplied three signed JPEGs from one test certificate, one unsigned JPEG and two remote references. The original files validated with untrusted signer status under default settings. All three became Trusted only in an isolated context with the fixture-specific test roots. Flipping the result through a policy change demonstrates why the trust policy must accompany any validation claim.

Appending one byte to each signed file produced Invalid and assertion.dataHash.mismatch under the default check. All three also failed with fixture trust enabled. The unsigned file had no manifest. Both remote references remained unresolved with remote retrieval disabled. No test roots were installed globally. These checks establish credential behavior, not the truth of depicted events or the trustworthiness of a production signer. [Results](media.json) · [Test](media.py)

## Reproduce

From tools/tracefield with Node 24 and Python 3.12, install the existing benchmark dependencies plus c2pa-python 0.39.2 and llama-cpp-python 0.3.38. Use the model filenames matching the JSONL stems with the .gguf extension. Compare the downloaded weights to the hashes in the logs. Sources are [SmolLM2 135M](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF), [SmolLM2 360M](https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF), [Qwen](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) and [Llama](https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF). Respect the respective model licenses. Use a disposable checkout with existing JSONL logs moved aside to regenerate. CPU backends can differ.

Place the six JPEGs named in media.json and certs/trust/test_settings.toml from the pinned revision in one directory. Download each language archive listed in languages.json and use the three-letter language code as its ZIP basename. Archives can change. Check hashes before comparing.

```sh
python -m validation40.score
node validation40/controls.cjs /tmp/controls.json
cmp /tmp/controls.json validation40/after.json
python -m validation40.languages /path/to/archives
python -m validation40.media /path/to/fixtures
npm test
python -B -m unittest test_v3 study40.test_exchange extension40.test_custody
node study40/run.cjs --verify
# Optional inference regeneration with archived logs moved aside
for model in /path/to/weights/*.gguf; do python -m validation40.live "$model"; done
python -m validation40.score
```
