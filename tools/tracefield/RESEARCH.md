# TraceField 0.8 | What an analyst can verify

**v0.10 update.** [Setup and access](SETUP.md) covers the new optional local collector, historic NASA tile retrieval, revision review and remaining validation gaps.
The most consequential risk is counting repeated reporting as independent corroboration. Start with **Spatial analysis → Evidence lineage**. Check the original bulletin, source, event, claim locator and file digest before counting sources. Two publications can share an upstream observation. A label is an analyst entry and may be wrong.

## Product comparison

| Reference workflow | Implemented in TraceField | Remaining gap and acceptance test |
| --- | --- | --- |
| [Palantir Foundry workflow lineage](https://www.palantir.com/docs/foundry/workflow-lineage/overview) | Searchable origin, source, event, claim and media trail with export. Local radius watch. | Managed ingestion, object permissions and downstream impact analysis. Revoke access to an upstream record and test every derived view and export before shared production use. |
| [Maltego graph collaboration](https://www.maltego.com/blog/share-live-graph-and-collaborate-in-maltego/) | Relationship paths, temporal filters, source review and a separate team pilot. | Concurrent graph editing and governed enrichment connectors. Test conflicting edits, provenance and provider entitlements. |
| [ArcGIS AllSource visibility](https://doc.arcgis.com/en/allsource/1.3/analysis/visibility-analysis/interactive-line-of-sight-basics.htm) | Rotatable elevation grid, sampled sightline, geographic overlap and uncertainty band. | Surveyed terrain, structures, vertical datum conversion, viewsheds and automated imagery acquisition. Compare against surveyed clear and blocked paths. |
| [Amped FIVE](https://ampedsoftware.com/five) | Original hashes, scene cues, individual frames, audio analysis and offline derivative manifests. | Calibrated enhancement and measurement, specialist decoding and independent forensic performance studies. Test known edits and benign recompression separately. |

### Satellite globe

The [public active catalog](https://celestrak.org/NORAD/elements/index.php?FORMAT=json-pretty) covers published active objects. [GP JSON](https://celestrak.org/NORAD/documentation/gp-data-formats.php) supports larger catalog IDs than legacy TLE. Import recent elements if online access fails. The catalog request omits observer coordinates. Browser location requires a separate action. The exported JSON includes the observer.

Gold marks estimated elevation at or above your cutoff for a sea-level observer. Set zero degrees for the geometric horizon. Rotate the globe to see the far side. Use the list for names and exact calculated angles. The clock advances every 15 seconds in live mode. This recalculates positions locally using SGP4. The loader attempts a two-hour browser cache. Elements more than 14 days from the selected time are excluded. Maneuvers and stale inputs can produce large errors even within that interval. A pass does not establish line of sight through terrain, optical visibility, sensor direction or image acquisition. Unpublished objects and debris are outside the active feed.

### Geography and claims

Area checks use filtered events. A watch checks newly added case IDs while this tab is open. The buffer represents uncertainty in the center. Review boundary matches manually. Import a rectangular grid such as `{"spacing":50,"heights":[[0,15,0],[0,12,0]]}` with metres for both spacing and heights, 2–160 samples per axis. Use zero-based column and row coordinates. Interpolation and curvature cannot recover missing buildings or terrain detail.

For image change, enter WGS84 bounds for two north-up images to resample their intersection. Check stable landmarks first. Shadows, season, camera angle and registration errors can mimic change. This is geographic alignment using supplied footprints, without automatic feature matching. Photo location without GPS uses nearest local visual references. Supply at least three geographically tagged examples. A poor reference set can yield a plausible wrong location. Confirm using independent landmarks. Video claim review expands limited English, Spanish, Portuguese and French terms. Word matches and negation cues cannot resolve meaning generally or infer intent.

### Forensic workflow

Keep a protected original and work on a copy. In Media lab, inspect up to 120 seconds of the first audio channel at 16 kHz (25 MB input limit). Check waveform, spectrum, level shifts and near-clipping flags against playback. Video scanning uses up to 240 samples on browser-decodable files up to 100 MB. Lower the interval for short edits. A small title change can be missed at the default difference threshold. Lighting changes can trigger false alarms. Record the settings and preserve original timestamps.

For offline checks use Python 3.12, FFmpeg and ffprobe, Tesseract with the requested language pack, and a virtual environment. Choose unused output names.

```sh
python -m pip install c2pa-python==0.39.2 sgp4==2.27
python authenticity.py original.jpg --ocr eng > report.json
python media_review.py original.mp4 new_review_folder
```

Omit the OCR option for video. In **Media lab → Signed provenance and OCR**, select the original and report, match the digest, review extracted text and attach the review to the selected event. A matching digest associates the file with the report. It does not authenticate the report author. Regenerate a received report independently. The [C2PA specification](https://spec.c2pa.org/) distinguishes asset binding from trust. Remote manifest retrieval is disabled. Missing credentials, an untrusted signer and broken binding require different follow-up. A trusted signature cannot establish the truth of a scene.

The FFmpeg companion checks timing gaps, silence, black frames and freezes in the first minute where streams permit. These are review leads. Normal recording and transcoding can cause each. No validated deepfake classifier, lie detector or independent manipulation verdict is provided. Before export, check the case summary, coordinates, faces, voices, OCR and file names. The confirmation is a manual checkpoint. It cannot guarantee redaction.

## Evidence from this release

Run `npm test` after installing dependencies, then `python -B -m unittest test_benchmark test_media`, `python -B provenance_test.py` (also needs OpenSSL) and `python -B orbit_check.py`. The comparison uses a separate Python SGP4 implementation and synthetic elements. Over 25 test times the largest differences were 0.002431 km in range and 0.0000279 degrees in elevation. Both implementations share the model. This does not measure actual position error.

The browser preview loaded 17,002 catalog entries, propagated 16,996 and skipped six in one run. Counts change. The generated audio level transition occurred at two seconds and the example video cut at four seconds. OCR recovered the training text. Fixtures covered unsigned, valid but untrusted, and edited signed images.

Independent validation remains open. Freeze a test set with known originals, transformations and representative devices. Separate related clips by recording session across tuning and holdout sets. Blind independent reviewers to the key. Report missed edits, false alarms, abstentions, timing error and reviewer disagreement by codec and device. Record software versions, input hashes and thresholds before opening the key. No such external result is claimed here.
