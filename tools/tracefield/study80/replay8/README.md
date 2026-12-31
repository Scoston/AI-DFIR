# TraceField 8 • Matched replay of archived answers

Run `python3 replay.py` (Python 3.11+, standard library, assertions enabled) to reproduce results.json. To check the compact answer extract against every record, pass the path of a [TraceField checkout](https://github.com/Scoston/AI-DFIR/tree/feature/tracefield/tools/tracefield) ending in tools/tracefield. The optional argument enables exact Git blob and answer comparisons. File identifiers are in archive.json. Each string is in ID order 0–47. O/C/U/X represent open, closed, unknown and conflict. The source generator recreates the full [6.3 bank](https://doi.org/10.5281/zenodo.25798414) and verifies the published digest before scoring its first 48 cases.

These exploratory secondary analyses use 384 constrained English outputs from eight checkpoints in [7.0](https://doi.org/10.5281/zenodo.25812192) and 144 answers from one checkpoint in [7.1](https://doi.org/10.5281/zenodo.25814008). Both use the same 48 underlying synthetic situations. No new model calls or human judgments.

## RQ07 • Do errors overlap?

Among 19 cross-family model pairs × 48 cases, 172 of 345 agreements were wrong. Among nine within-family pairs, 74 of 142 agreements were wrong. The groups are Llama, Qwen and SmolLM2. The unit is a model pair on one case. Many comparisons share the same model or case.

For each pair and true class, multiply the two frequencies of each identical wrong label and divide by class size (12). Summing these counts gives 177.92 expected cross-family and 71.08 within-family identical errors if outputs were independently permuted within class. High shared error counts alone give little evidence of extra dependence beyond label preferences here. English and Chinese agreed incorrectly 34 times out of 46 agreements, exactly the expected 34 identical errors across all 48 comparisons because English always said open. This does not establish translation quality or national differences.

## RQ16 • Can a separate check improve selective decisions?

The unique vote leader with at least four of eight votes was right 23 times, wrong 21 times and deferred four times. A separate rule parsed the requested hour and report text, keeping a proposed open/closed answer only when the observed set at that hour was exactly that label. It retained 23 correct answers, zero errors and 25 holds. **It answered none of the 24 conflict or missing-evidence cases.** It did not explain or resolve them.

At equal coverage (23/48), ranking leaders by vote count then ascending case ID gave 15 correct and eight wrong. Choosing any four of the 25 tied cases at the cutoff gives between 15 and 19 correct. Different methods can answer different subsets. The check knows the exact grammar and mirrors part of the synthetic labeling rule. It is a software control, not independent ground truth or an estimate of field accuracy. It cannot verify a false report or detect tampered input. Re-test on independently adjudicated cases and unfamiliar templates before use.

Generator adapted from Stephen Coston, TraceField 6.3. Answer encodings derived from Stephen Coston, TraceField 7.0 and 7.1. Data, results and text CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Code Apache 2.0.
