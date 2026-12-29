# Research release verification

28 December 2026 · Synthetic and local checks. Run from tools/tracefield. Use disposable directories outside the checkout. Install dependencies described in SETUP.md, STUDY.md and MODELS22.md. Keep OpenCV and the pinned benchmark environment separate if their NumPy requirements differ.

| Area | Command or check | Outcome |
| --- | --- | --- |
| Existing workbench and study scripts | npm test | Passed, including the 19 numbered v2 checks, study simulations and adjudication controls |
| Python components | python -B -m unittest discover | 16 passed with media dependencies, including the local model collector fixture |
| Original validation and corrections | python -B validate11.py | 975 recovered, 184 repeats and 79 independent pairs queued |
| Replay | python -B lab20.py verify compared with RESULTS20.json | Exact match |
| Four-model experiment | python -B compare22.py verify | All 480 cases, both treatments and deterministic policy reproduced |
| Submission scoring | python -B -m unittest test_compare22 | Fixture-only scoring, rejected missing, repeated, invalid and mismatched submissions |
| Local model collection | python -B -m unittest test_llm22 | Two scripted adapters, 960 synthetic requests, ID mismatch and overwrite rejection. No live LLM results. |
| Orbital calculations | python -B orbit_check.py | 25 epochs, max range difference 0.002431 km |
| OCR and provenance | python -B provenance_test.py | Unsigned, untrusted and edited fixtures passed |
| Team restore | node drill.cjs | 24 concurrent local reads before and after restore |
| Research interface | Open all 2 × 2 × 5 combinations | All matrix totals 240, diagonals matched correct counts |
| Study materials | Open packet and each section | Six draft headings present |

These checks do not cover real analysts, institutional decisions, live third-party model outputs, credential-dependent network integrations, every supported hardware or browser combination, or external replication. No participant data, private answer keys or credentials belong in a release.

## Publishing

Run python build-research.py with Pandoc installed. The resulting public bundle contains index.html, packet.html and scores.json in dist/research. Publish those files and an empty .nojekyll at the root of the dedicated gh-pages branch. The workbench serves its own copy. Keep both copies synchronized when measurements change. Check scores.json against MODELS22.json and repeat all evidence selectors. Check the links to the protocol, archives, practice page, and tools. A build succeeding alone does not verify the rendered site.
