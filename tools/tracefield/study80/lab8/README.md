# TraceField 8 | Sensitivity experiments

Run `python3 lab.py` in this directory using CPython 3.12.16. Compare stdout with results.json. Standard library only, no downloads or network requests. Four deterministic streams use seed 8000 plus the question number. Unit checks run before the experiments. The data generator in lab.py defines the fixtures, labels and thresholds. The exploratory results describe only these draws. They do not measure production accuracy, imply causality or support automated decisions.

## Inputs and interpretations

* RQ11. In 64 simulated grayscale raster pairs of 28 by 28 cells, shift by up to two cells, inject brightness changes, noise, a local change and a partly masked cloud. Compare raw differences with integer registration and median illumination correction, threshold 30. Both methods score the same 41,350 pixels. Precision improves from 5.08% to 68.41%, while recall drops from 70.13% to 68.45%. Counting unscored changes as misses reduces adjusted recall to 56.68%. The random texture favors alignment. The mask uses noisy known cloud positions. Independent satellite scenes, seasonal variation, sensor harmonization and real masks are outstanding. Import register with two dictionaries keyed by (row, column) and an optional after-image exclusion set. It returns shift, illumination offset and a sparse change mask. Unscored cells are unknown.
* RQ12. Compare 100 synthetic 9 by 8 thumbnails with four transformations each. Nearest horizontal gradient fingerprint within eight bit differences finds all 100 mild edits and none of the one-column shifts. Unrelated noise produces zero flags. Another 53 flags on 100 stronger edits of the same originals measure sensitivity, not independent false alarms. A match is a review lead. No real archive or timestamp inference was tested.
* RQ13. Simulate 800 independent 41-return windows, half with a signed shock of three residual standard deviations. Flag absolute deviations exceeding two prior population standard deviations. Subtracting the benchmark with unit exposure cuts false positives from 123 to 43 among 400 controls. Detection rises from 196 to 311 of 400 shocks. Exposure varies from 0.65 to 1.35. The injected shared factor favors adjustment. Actual filings, market calendars, multiplicity and confounders require separate validation.
* RQ17. Simulate 200 ten-event timelines with delayed receipt. Supply 20% of possible ordered pairs in expectation from known truth. Pairwise accuracy rises from 77.46% to 82.69% with clean edges. Reversing edges with probability 12% causes 23 cyclic holds. On the 177 retained cases accuracy falls to 76.95% against 77.53% for matched receipt order. The clean condition uses oracle information. No automated relation extraction is implied. Replication should use independently adjudicated edges. Events within cases and pixels within scenes are correlated.

## Local commands

Each command accepts one JSON object on stdin. Use public or synthetic records. Invalid inputs or cycles raise errors.

    echo '{"arrival":["shop","hub","port"],"edges":[["port","hub"],["hub","shop"]]}' | python3 lab.py timeline
    echo '{"arrival":["shop","hub","port"],"edges":[["port","hub"],["hub","shop"]],"unavailable":["hub"]}' | python3 lab.py cascade
    echo '{"rows":[[100,200,0.75,1],[200,300,0.25,0]]}' | python3 lab.py forecast
    echo '{"series":[1,2,1,2,1,2,1,2,1,2,5],"benchmark":[0,0,0,0,0,0,0,0,0,0,1]}' | python3 lab.py event

Each edge points from prerequisite to dependent. Cascade reports possible impacts under an all-required assumption, without estimating actual outages. Forecast scores completed binary predictions as mean squared probability error (Brier score, lower is better). Rows contain UTC issue and target timestamps in the same numeric unit, probability and outcome. Timestamp checks do not prove prospective recording. Nearest accepts image (72 numbers) and archive (integer fingerprint list) and returns bit distance and index. Preprocessing and verification remain caller responsibilities.

Original code Apache-2.0. Report and results CC BY 4.0, Stephen Coston.
