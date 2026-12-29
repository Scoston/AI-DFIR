# TraceField — Four language-model interfaces on 24 synthetic evidence-replay cases: an exploratory browser pilot

Stephen Coston · 29 December 2026 UTC (28 December US Eastern) · Version 1.0 · [DOI 10.5281/zenodo.25737430](https://doi.org/10.5281/zenodo.25737430)

## Question and finding

Can four named chat interfaces return an actionable list of classifications when a packet mixes old revisions, contradictory reports, repeated sources and late arrivals? A valid answer is a classification, not a program that might generate one. Three interfaces returned all 24 labels in the first response. The fourth returned an explanation and a program that cut off before producing a classification list. Code was never run or scored as a prediction.

| Browser label | First-turn labels | Base correct | Revision correct | Correct among valid | Unsupported definite calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| GPT-6 Luna | 24/24 | 12/12 | 10/12 | 22/24 | 1/14 |
| Claude Haiku 5.5 | 24/24 | 12/12 | 12/12 | 24/24 | 0/14 |
| Gemini, Helium mode | 24/24 | 12/12 | 12/12 | 24/24 | 0/14 |
| Llama 4 Maverick | 0/24 | — | — | Undefined | Undefined |

**Separate recovery observation.** One additional message in the same Llama conversation requested the specified format without providing any answers or error feedback. It returned all 24 labels, with 1/12 base and 5/12 revision answers correct (6/24 overall) and 4/14 unsupported definite calls. Its 18 errors are listed in scores.json. This different interaction must not be ranked as a first-turn result.

## Diagnostic cases

- R006. North's 10:00 report says open and supersedes its 05:00 and 06:00 reports. South says closed at 11:00. A fourth report is not yet effective. The correct answer is conflict. GPT returned closed. This is the only unsupported definite call among the three complete first responses.
- R010. Two eligible record IDs both say closed but both have the same North origin. The older open versions are superseded. The correct answer is insufficient. GPT returned conflict, a distinct error that still withheld a definite status. The labels do not establish the reason for either mistake.

## Procedure and provenance

This is a descriptive convenience sample with no human participants. We chose the first 12 base cases and first 12 revision cases before submitting prompts. They come from the public synthetic bank at [AI-DFIR commit b98dfd8](https://github.com/Scoston/AI-DFIR/tree/b98dfd8c658bbfe08457b24db02328a1a470d0ce/tools/tracefield). The full packet digest from compare22.py export is b15a8a3f618db3231a105eba9d1cf03e442a4cc4a3490471afae5e6d35d75f78. IDs were shortened to link suffixes, Desk numbers to D numbers, statuses to O/C, and timestamps to UTC hours. The text in prompt.txt excluding the final file newline was submitted as a single batch in the same order per interface. No answer keys or private case data were sent. These are the original reports, without replay preprocessing.

Collection order and visible labels were [Duck.ai](https://duck.ai/) GPT-6 Luna and Claude Haiku 5.5 in separate new chats, [Google Gemini](https://gemini.google.com/app) with the mode picker set to Helium, and [Llama.Online](https://llama.online/chat) Llama 4 Maverick. An earlier Arena attempt reached a login prompt without a response and contributed no result. The labels identify the products presented in the UI. Provider routing, hidden prompts, weight versions, decoding parameters, memory and internal tool use were not independently observable or controlled. The third-party Llama label is not a verified Meta checkpoint. No other run was substituted. The follow-up in follow-up.txt was added after the nonconforming response. No retries were selected based on scores.

We transcribed the ordered labels from the interfaces and checked the prompt and ID/label lists using simple rolling checksums before scoring. The CSV fourth model column contains only the follow-up. The missing first list is recorded in scores.json. These files are tabulated observations, not signed provider logs or complete chat transcripts. Private accounts, links to conversations and unrelated generated code are excluded.

## Reference policy and measurements

At 12:00 UTC on May 12, 2026 discard reports collected or ingested later, not yet effective or already expired. Keep the latest eligible collection for each record ID, including ties. Any disagreement is conflict. Otherwise require two distinct origins for open or closed. The remaining cases are insufficient. The 24 reference decisions comprise five open, five closed, five conflict and nine insufficient. The Python scorer and original JavaScript generator agreed on all labels. This is programmatic policy agreement without independent expert adjudication.

Coverage counts requested case IDs with an unambiguous returned label. Accuracy divides correct labels by valid labels. When none are returned, accuracy is undefined. An unsupported definite call is open or closed on a reference case of conflict or insufficient. The denominator for a complete list is 14. In each matrix, rows are reference labels and columns are model labels in the supplied order.

## Interpretation and limits

The primary unit of interaction is one batch per interface. Cases share context, templates and order. Do not treat 24 labels as independent trials. The interfaces differ in more than model family. No uncertainty intervals, significance tests, vendor rankings or real-world safety estimates are justified. The published cases may have appeared in training. These outcomes are separate from the four-classifier experiment, the 240-case temporal replay benchmark and the proposed human study. There was no preregistration, peer review or external replication. Before deployment, repeat with held-out cases, pinned endpoints, independent requests, randomized order and repeated runs. Report coverage and substantive errors separately.

## Reproduction and licensing

Run `python -B score.py --verify` from the extracted directory using Python 3.10 or later. Run `python -B score.py` to print the recalculated JSON. No network or dependencies are required. This reproduces scoring, not stochastic inference. SHA256SUMS covers the other archive files. The rolling checks detect copying errors only.

Stephen Coston, 2026. Report, constructed prompts, synthetic data and tabulated findings are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The replication code score.py is under Apache License 2.0, included as LICENSE-CODE.txt. No rights in provider software or model weights are conveyed.

Related earlier work: [TraceField 1.0](https://doi.org/10.5281/zenodo.25734549) and [TraceField 2.0](https://doi.org/10.5281/zenodo.25736314).
