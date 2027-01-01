# TraceField 7.1 — Three public review frameworks and a matched language pilot

Stephen Coston · 30 December 2026 · Exploratory research supplement to [7.0](https://doi.org/10.5281/zenodo.25812192)

## Design review

Which gaps can different public frameworks surface in the same assessment? We designed three advisory checks. They never vote, certify a claim, or release a hold. These are author-designed adaptations. The documents differ in purpose and are not comparable intelligence doctrines. No officials or human subjects participated.

| Public source | Design interpretation | Failure to investigate |
|---|---|---|
| [US ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) | Record uncertainty and seek a competing explanation | Agreement can mask a missing alternative. Seek contrary observations before accepting a claim. |
| [Russian Federal Law 282-FZ, Article 4, Rosstat copy](https://www.rosstat.gov.ru/storage/mediabank/282-FZ-29112007.pdf#page=3) | Check completeness, timeliness and collection method | A fresh dashboard can still lack reports. Reconcile expected IDs with supplied unique counts and inspect dates. |
| [China NBS national statistical quality framework, 2021](https://www.stats.gov.cn/sj/zxfb/202302/t20230203_1901137.html) | Compare scope, definitions, period and consistency | Observations may describe different windows. Retain contradictory reports and check original terms. |

We toggled three omissions in all eight combinations. The intended profile flagged each corresponding gap without changing the underlying disposition. A separate contradictory stance stayed on hold. This checks software routing, not analytical effectiveness. Identical metadata can conceal different definitions. Matching counts cannot prove completeness.

## Does changing the input language change the answer?

Each of 48 synthetic time-specific cases was rendered in English, Russian and simplified Chinese. One local SmolLM2-135M-Instruct-Q4_K_M checkpoint received all 144 prompts. Exact-hour reports determine the key. Four balanced classes have 12 cases each. Output used an English four-label grammar. Prompts are author-generated with no independent bilingual validation. We used the first 48 frozen 6.3 cases, replacing entities with port A and retaining the same times, order and report values across languages.

| Input | Correct | Open responses | Correct conflict | Correct unknown |
|---|---:|---:|---:|---:|
| English |12/48|48|0/12|0/12|
| Russian |9/48|3|5/12|3/12|
| Simplified Chinese |12/48|46|0/12|0/12|

Answers changed on 45 English–Russian pairs, two English–Chinese pairs and 44 Russian–Chinese pairs. All three agreed on three cases, only one correctly. English and Chinese agreed on 46/48 despite both scoring at the constant-label baseline. Treat translations as related evidence. Do not use agreement as validation. The outputs are unsuitable for operational judgment.

Language, phrasing, tokenization and label mappings are confounded. One model and one template cannot establish national differences or general translation effects. The three controls were tested independently of the language experiment.

## Replication and open work

Run python study71/score.py and node study71/test.cjs from the package root. For fresh inference, move the supplied study71 JSONL out of a working copy and run python study71/run.py followed by the matching GGUF path. See validation40/weights.json for the checksum. llama-cpp-python 0.3.38, seed 630001, temperature zero, context 512, eight output tokens, three threads. No weights distributed.

For independent validation, freeze new cases, have two independent bilingual reviewers assess equivalence blind to outputs and adjudicate disagreements before scoring. Counterbalance language order, rotate labels, vary model families and report paired changes and uncertainty by case. Human decision comparisons require an approved protocol, recruitment and a powered sample. No such data are claimed. The prior register remains applicable.

Report, prompts and results CC BY 4.0. Code Apache 2.0.
