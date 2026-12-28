# TraceField 0.7 | Media evidence review

## Critical assessment

The previous workbench could plot supplied points, compare nearby reports, play media, preserve file digests and organize claims. It lacked a reliable path from a photograph to a mapped observation and from a timecoded statement to the evidence that challenges it. This release separates file integrity, the claimed location, the contents of a statement and the speaker's intent.

## Photo workflow

- Select an original photo up to 40 MB. The bundled [exifr](https://github.com/MikeKovarik/exifr) 7.1.3 reader runs locally. The full UMD build and its MIT license are under dist. JPEG is the primary tested format. Browser codecs and metadata containers affect other formats.
- Validate degrees, minutes, seconds and hemisphere references. A zero pair is flagged as a possible placeholder. The map displays the recorded position. GPS time describes a fix. The camera clock may use a different timezone. Reported horizontal error comes from the file and has no independent verification. See [ExifTool GPS fields](https://exiftool.org/TagNames/GPS.html).
- Use the radius and optional time window to compare up to 20 nearest reports in Explorer scope. The tool uses spherical distance and initial bearing. The simplified map is for orientation. Opening the detailed map shares coordinates externally after confirmation. The photo itself is never sent by this workflow.
- Without coordinates, compare up to 20 local, geotagged reference images. Rank by horizontal differences in a 9-by-8 luminance thumbnail plus mean absolute intensity difference. SHA-256 identifies identical bytes. A similar image can be a false match. Different crops, viewpoints, blank skies and repeated architecture are particularly difficult. Select a candidate explicitly and document the evidence. Sources can share the same mistaken location.
- A manual correction or missing fix time needs an analyst explanation and UTC observation time. Preserve the original. GeoJSON and case exports include sensitive coordinates and identifiers. Masked reports still need manual checking for location clues in notes.
- [GeoCLIP](https://arxiv.org/abs/2309.16020) illustrates learned geographic retrieval. TraceField does not run a worldwide visual geolocation model. A credible evaluation would use unseen sites and devices, remove near-duplicates, measure error by distance band and report abstentions separately. Evaluate each region and urban versus rural coverage before introducing automatic suggestions.

## Video workflow

Use a browser-playable video up to 100 MB. Set an interval manually or load up to 3,000 SRT, WebVTT or Whisper JSON cues in 2 MB. Timing is in seconds relative to the start of the file. Browser seeking is approximate. Check the original audio and surrounding context. Draft transcripts can mishear negation, dates or names.

For optional offline speech recognition install faster-whisper in a local environment with compatible local model weights and run

    python video_cues.py clip.mp4 /path/to/local/model cues.json

Choose the same video and the resulting JSON. The companion checks the video digest before and after transcription. Import rejects a mismatched mediaSha256. Ordinary subtitles may lack that field. A matching hash alone cannot authenticate the transcript or the speaker.

The browser ranks report titles and notes by TF-IDF cosine similarity. Inspect shared terms and the underlying records. Simple English word pairs and different numeric tokens flag questions for review. These rules miss paraphrases and can mishandle negation, time changes, units, sarcasm and different subjects. A score measures vocabulary overlap. Check for copied sources before treating a match as corroboration.

Select an event and record whether the statement is consistent with it, in tension with it or unresolved. Record the reason and alternatives. The graph stores a proposed link with the statement, rationale, video digest, time range and loaded transcript digest when available. Export case JSON and preserve the original media, transcript and independent reference separately. Anyone with unmasked exports may see the quoted words.

## Why the tool does not classify speakers as liars

- [Vrij, Hartwig and Granhag](https://pubmed.ncbi.nlm.nih.gov/30609913/) review the weakness of nonverbal cues. Facial movement, gaze and signs of stress have multiple explanations.
- [Silent Talker](https://onlinelibrary.wiley.com/doi/abs/10.1002/acp.1204) illustrates facial-cue classification. [The 2024 high- versus low-stakes comparison](https://www.sciencedirect.com/science/article/pii/S0957417424005505) identifies dataset bias and problems combining settings.
- [DecepBench](https://aclanthology.org/2025.sicon-1.3/) studies multimodal models on game-show clips. The [2026 SVC challenge](https://openaccess.thecvf.com/content/CVPR2026W/SVC/papers/Zhu_SVC_2026_the_Second_Multimodal_Deception_Detection_Challenge_and_the_CVPRW_2026_paper.pdf) evaluates defined benchmark tasks. Performance on those tasks does not validate a verdict on an unseen interview.
- [NIST AI 100-4](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-4.pdf) discusses synthetic content and provenance. [C2PA](https://c2pa.org/faqs/) describes signed content history. A genuine video can contain a mistaken statement. An altered video may accurately quote a fact. Neither establishes intent.

## Remaining priorities and acceptance tests

1. Validate signed provenance with an established C2PA verifier and distinguish absent credentials, an invalid signature and an untrusted signer. Current browser digest checks only compare bytes.
2. Test location candidates against independently surveyed originals, edited tags, screenshots, compressed duplicates and cases with no reference match. Report false locations and abstentions.
3. Benchmark evidence retrieval with unseen languages, negation, ambiguous timelines and deliberately conflicting records. Compare blinded reviewer error and review time. Include unresolved decisions.
4. Add disclosure review across every export, test mobile memory pressure and independently assess access controls before handling sensitive operational evidence.

Run npm ci, npm test and python -B -m unittest test_benchmark test_media. The bundled examples are generated test cards with fictional claims. Tests cover a geotagged JPEG, stripped GPS, invalid fields, bearings, cue parsing, mismatched video hashes, graph persistence, masking and seal changes. The speech companion test uses a stub. This is functional testing, with no human deception accuracy or independent location accuracy claimed.
