# TraceField | Evidence reliability

[7.1 study](https://doi.org/10.5281/zenodo.25814008) · [Three public frameworks and matched language pilot](study71/REPORT.md)

[7.0 study](https://doi.org/10.5281/zenodo.25812192) · [Results](study70/REPORT.md) · [Verification and open items](study70/STATUS.md)

[6.3 · Eight-checkpoint voting pilot](https://doi.org/10.5281/zenodo.25798414) · [30 questions and engineering status](study63/STATUS.md) · [Report](study63/REPORT.md)

[TraceField 6.2 · When agreement hides shared errors](https://doi.org/10.5281/zenodo.25796844) · [Results](https://tracefield.stephencoston27.chatgpt.site/research/#v62) · [Report](study60/REPORT62.md)

[6.1 engineering preview and status of recommendations 1–100](study60/STATUS61.md) · [Controlled fixture results](dist/validation61.json) · [Updated LinkedIn draft](study60/LINKEDIN.md)

[When three models agree · DOI 10.5281/zenodo.25772710](https://doi.org/10.5281/zenodo.25772710) · [6.0 report](study60/REPORT.md)

[6.0 decision review preview](study60/README.md) · [Requirement status](study60/STATUS.md) · [Live review](https://tracefield.stephencoston27.chatgpt.site/review60.html)

[5.0 research preview](study50/README.md) · [Evidence review and offline copy](https://tracefield.stephencoston27.chatgpt.site/assurance.html) · [Live monitoring](https://tracefield.stephencoston27.chatgpt.site/health.html)

[Scheduled collection and key setup](MONITOR.md) · [Live health and alerts](https://tracefield.stephencoston27.chatgpt.site/health.html)

[API and file directory](https://tracefield.stephencoston27.chatgpt.site/feeds.html) · [Flights](https://tracefield.stephencoston27.chatgpt.site/#flights) · [Satellite downloads](https://tracefield.stephencoston27.chatgpt.site/feeds.html#space)

December 29, 2026 · The public app opens with training data. Choose New case before adding real events. Regional flight snapshots use adsb.lol (ODbL 1.0). Only a rounded area and radius are required. The server may cache responses for 45 seconds. Start watch refreshes every three minutes until hidden, stopped or interrupted. Explorer receives a static copy only upon request. For a file-only host use Open current JSON and Load saved snapshot. Static hosting alone cannot run /api/flights. For an isolated local deployment use the team server with the setup in OPERATIONS.md or run node build-air.mjs in the hosted project with its worker manifest. Never serve private project files as the public root.

Ship tracking accepts NOAA CSV, AISHub format=1 JSON and legacy AISStream files. [AISStream](https://aisstream.io/) no longer issues keys and ends service on December 31, 2026. [AISHub](https://www.aishub.net/api) requires separate access. Authorization and credentials stay with the operator. The archived v4 study is unchanged.

[Follow-up validation — live models, seven languages, three hosts and C2PA](validation40/README.md)

[TraceField 4.0 study · 10.5281/zenodo.25760468](https://doi.org/10.5281/zenodo.25760468) · [Post-publication work and tests](extension40/README.md)

[30-item implementation audit](V4.md) · [Six synthetic studies and two human protocols](study40/REPORT.md) · [Try Reliability](https://tracefield.stephencoston27.chatgpt.site)

Start with the Reliability tab. Review the controlled-language restrictions before entering evidence. Probability scenarios are exploratory. Human outcomes, independent replication, live provider comparisons and production integration remain unverified. Earlier release notes follow.

[Published v3.0 study · DOI 10.5281/zenodo.25738164](https://doi.org/10.5281/zenodo.25738164) · [Verification and follow-up](VERIFY30.md)

Stephen Coston, 29 December 2026. Report and synthetic tables CC BY 4.0. Source code Apache 2.0.

[Open the hosted workbench](https://tracefield.stephencoston27.chatgpt.site)

## v3.0 | Evidence and decision review

[30-item release audit](V3.md) · [2,000 paired synthetic runs](study30/REPORT.md) · [Results explorer](https://scoston.github.io/AI-DFIR/#v3)

Open Assessment to review claim scope, independent reporting and calibration. In Research lab choose Load scenario, then Compare scenarios. The private server supports authenticated approval or dissent. Hidden duplication with false provenance still defeats both tested versions. The human study, independent replication and live four-provider benchmark remain open. Earlier version notes below are historical. Use V3.md for current data formats.

## Four-interface language-model pilot

[Published report and archive](https://doi.org/10.5281/zenodo.25737430) · [Case explorer](https://scoston.github.io/AI-DFIR/#pilot) · [Methods](study23/README.md) · [Responses](study23/responses.csv)

On one shared 24-case prompt per browser interface, GPT-6 Luna matched 22 references and Claude Haiku 5.5 and Gemini Helium each matched 24. Llama 4 Maverick supplied no first-turn labels. A separately prompted follow-up matched six. These interface observations cannot establish a general model ranking. This pilot is separate from the planned 480 independent requests per LLM and the earlier classifier benchmark. Run `python -B study23/score.py --verify` and `python -B -m unittest test_pilot23` to reproduce the scoring and verify every prompt row against the JavaScript source bank.

## Research website and model comparison

[GitHub Pages research website](https://scoston.github.io/AI-DFIR/) · [Workbench research mirror](https://tracefield.stephencoston27.chatgpt.site/research/) · [Experiment](MODELS22.md) · [Raw scores](MODELS22.json) · [Verification log](VERIFY22.md) · [Review and recruitment drafts](study22/)

The public website covers the original validation, archive corrections, temporal replay, simulated analyst rehearsal and four-model comparison. No human performance results are claimed. Run `python compare22.py verify` and `python build-research.py` with Pandoc installed to regenerate the research pages in dist/research. Serve that directory as static content. Never deploy a private study directory.

## Three-arm analyst study · Rehearsal

[Try the practice case](https://tracefield.stephencoston27.chatgpt.site/trial.html) · [Protocol and offline coordinator instructions](TRIAL.md) · [Software rehearsal](REHEARSAL.json)

No human participants have been enrolled. The local runner compares unaided review, a fixed classifier and TraceField evidence review. Run `node trial-test.cjs` to check masking and scoring. Keep field files outside this repository.

## v2.0 | Evidence conflicts, independent review and research lab

[Guide to all 20 workflows](V2.md) · [Published replay benchmark](https://doi.org/10.5281/zenodo.25736314) · [Report](REPLAY20.md) · [Results](RESULTS20.json)

Open Assessment → Try harbor case → Record assessment. Research lab includes calibration, event studies, service dependencies, geospatial comparison and aggregate pooling. Source review now preserves simultaneous conflicting reports across the entire accepted timeline. The synthetic test matched a separate reference for all 240 cases in both input orders. This is local technical validation. Independent field validation remains open.

## v1.1 | Breach disclosures, bot activity and evidence recovery

[Release guide and regression results](V11.md) · [Breach data with SEC sources](dist/register.js)

Open Breach register to compare exposure and prices by sector, Bot activity for local defensive log review, or Source review to replay the session archive. The replay regression recovered 975 of 975 synthetic observations. The wider review queue flagged 184 of 200 repeats and 79 of 200 independent pairs. Analyst review remains essential. See the guide for encrypted cold recovery, paired examiner scoring and the remaining external validation work.

## v1.0 | Evidence replay, vessel tracks and face comparison

[Published study · DOI 10.5281/zenodo.25734549](https://doi.org/10.5281/zenodo.25734549)

[Setup and usage](V1.md) · [Five-question study](STUDY.md) · [Original citation](https://doi.org/10.5281/zenodo.25734549)

Run `npm ci` and `npm run models` before serving dist. Public sessions support AIS voyage replay and local one-to-one photo comparison. The optional live AIS collector runs separately. Historical review now retains 20 versions per inbox link. The study measures technical behavior. Independent human validation remains open.

## v0.11 Source review

[Telegram, provider access, team deployment and validation](OPERATIONS.md) · [YouTube and other prerequisites](SETUP.md)

Open **Source review → Try training channel**. At 15:03 UTC the fictional ferry report says service is suspended. Select **Show latest** to see the 15:06 correction. Use **Try training reports** and search for harbor. The examples use synthetic data.

New local components include supervised collectors, opt-in retention, sign-in gateway support, automatic masking, optional model adapters and a blind media exercise. The public site is session-local. No enterprise tenant, credentialed feeds, model weights or examiner validation are included. The sections below describe prior releases.

## Start here

**[API keys, applications and setup instructions](SETUP.md)** · [YouTube walkthrough](SETUP.md#youtube-data-api-v3) · [Background collector](SETUP.md#social-sources-and-continuous-polling) · [Media dependencies](SETUP.md#local-media-tools)

Use **Setup & access** on the public site to check device support and open the YouTube key field. Basic review works without credentials. For offline components run `python check_setup.py` to see which optional packages are installed.

## v0.10 Source history and historical imagery

- Social monitor keeps up to five previous observations per link, groups repeated wording and shows keyword matches. Export aggregate counts separately from the raw inbox.
- The optional local Node collector polls Bluesky, Mastodon or authorized X recent search. It records new or changed observations in a linked JSONL log. Keep a separate final digest to detect changes. The hosted site does not run a persistent collector.
- Import collector logs and authorized normalized JSON records. Native Meta and TikTok live API access is outside this release.
- Media lab can retrieve two dated NASA MODIS Terra tiles and export their references and digests. Inspect both sources before interpreting pixel changes.
- The local team pilot now serves the social monitor and setup scripts. Earlier version notes below describe the corresponding releases.

## v0.9 Social monitoring and English drafts

Open **Social monitor → Fetch latest** for the public Bluesky example, or choose Mastodon and enter a hashtag. **Watch every 90 s** polls one query while the browser tab is visible. **Try sample** adds a fictional Spanish alert. Use **Translate selected** after choosing an engine. For public text only, MyMemory requires confirmation and sends the text off device. A separate YouTube live listing search needs a restricted key.

See [social review and stream translation](SOCIAL.md) for privacy, offline captions, validation and known gaps. No collection starts automatically. The inbox is temporary. Export it separately before leaving or switching cases.

## v0.8 Satellite globe, spatial analysis and forensic review

* **Satellite globe** starts with fictional orbits. Select **Load active satellites**, then **Use my location** or enter a point and choose **Apply point**. Select a result for its track. Set a UTC time to review an event within the orbital data window.
* **Spatial analysis** traces sources, checks nearby records against a boundary with uncertainty and models terrain visibility. The optional watch operates on new records in the open session.
* **Media lab** offers a generated audio signal and a video example. Run **Scan scenes**, select a thumbnail and inspect the original. Signed provenance and OCR require the Python companion.
* [Read the comparison, methods, test results and outstanding work](RESEARCH.md). The sections below describe earlier versions. The new image overlap option can also compare north-up images of different extents.

## v0.7 Photo location and video claims

Open **Photo location → Try GPS example** to see a synthetic geotagged JPEG, fix time, reported error and nearby case reports. Choose **Add photo to Explorer** to retain the observation. Original files stay local. The optional detailed map sends coordinates to OpenStreetMap after confirmation.

Open **Video claims → Try video example**. Select the first cue, then the Harbor closure notice match. Compare dates and wording, enter a reason and save a proposed link. Review it under **Link analysis**. A discrepancy alone cannot identify deliberate deception.

Read [media research, limitations and testing](MEDIA.md) before using real evidence. Export full case JSON before leaving. The separate video review JSON contains only one assessment. Protect unmasked exports.

## v0.6 Case desk

In **Link analysis**, choose **Find shortest path**. Set **Effective on** to June 14, 2026, then June 15. The ferry suspension link ends on June 14. Unknown bounds are allowed by default. Turn on **Require both dates** for a stricter review. **Export path JSON** contains unmasked evidence, IDs, merge rationale and filter settings.

Open **Case desk** to edit dates and citations, reconcile identities, compare effective dates, inspect communities, weigh competing explanations, prepare blind assessments and assign review tasks. Save changes within each panel before switching. Export case before closing the browser. See the [design, study protocol and limitations](DESIGN.md).

**Team pilot** uses the existing separate loopback service. Save a shared case and load it with a different editor identity. That editor can sign off the exact loaded revision. Saving another revision resets approval. Approved counts require both authenticated sign-off and the disclosure checks in Case controls. Local summaries are separate and use typed names. The public deployment has no shared case database.

Use the synthetic harbor exercise to compare three reports. The ferry desk cites the port bulletin. The swell advisory comes from a separate desk and provides context, not proof of the closure. Change the radius to 75 km and see which report remains. The original source field is analyst supplied, defaults to the source label, and compares trimmed, lowercased strings. Unique labels are not proof of independent observations.

## v0.5 link analysis

Open **Link analysis** in the demo and choose **Find shortest path**. The proposed signer and Blue Quay Transit are four links apart. Read the arrows and evidence cards. Switch Claims to **Supported only** and the proposed signer disappears. Reset filters and try excluding Port bulletin. Select the two Mira Vale entries to compare their identifiers and roles.

Use **+ Relationship** to attach a claim to a report. Reuse an existing node only after checking its identity. Enter the basis for each assertion. Open **Review relationships** to dispute or withdraw a link. Export the full case before closing the tab. GraphML exports the active graph in clear text, including aliases and evidence. GeoJSON omits the relationship ledger. Read the [critical review and testing plan](REVIEW.md) before using real records.

## v0.4 review guide

The public workbench stores case data in memory. Keep original files separate. For the 13 requested capabilities, use the following controls.

1. **Review → Competing hypotheses.** The built-in classifier matches English word sets to five prompt pairs. A two-class Naive Bayes ranker trained on six illustrative phrases orders the alternatives. It does not infer what happened. The optional LanguageModel prompt runs on supported devices only. It uses the selected event and up to five nearest filtered events with truncated text. Verify generated references manually. The test browser exposed the API but could not run the generative model.
2. **Conflicts.** Add lines such as “Claim: Pier 5 = closed” and “Claim: Pier 5 = open” to notes. The engine also looks for simple English status phrases. It flags differences within 24 hours and 0.05 degrees on each axis and displays at most 100. Distinct places, process changes and negations can create false matches.
3. **Provenance.** Review the dependency and completeness indicators per filtered event. A digest shared across records scores 100 for dependency. Otherwise n records with one origin score 100 × (1 − 1/n). Provenance gives equal credit for a source, timestamp, distinct origin label and digest. Source and time are required fields, so ordinary records start at 50. These are descriptive, not calibrated.
4. **Activity → Seal case.** Enter a custodian and purpose. Store the displayed root separately from the packet. Each action chains to the prior SHA-256 value. A final hash covers that chain, events, mode and export time. Verify against the independently retained value. This detects post-seal edits, not changes made before sealing. Entries are self-reported and limited to the last 5,000. This does not authenticate identities or timestamps. The packet contains full unredacted case metadata and notes. Radio logs and original media require separate preservation.
5. **Briefing → Cited report.** Masking defaults on for this report only. It removes source labels, coordinates and file details and masks common contacts, IDs, URLs, IPv4 patterns and up to 50 user-supplied terms. Manually check remaining text, dates, names, locations and aliases. No image or voice redaction.
6. **Explorer → Timeline replay.** Replay the filtered UTC sequence or scrub manually. The visible prefix becomes the scope for review and briefing. Show all restores the timeline.
7. **Speech quality.** The Whisper companion now reports source language, exp(mean token log probability) and no-speech estimates by segment when available. The review flag uses log probability below −0.7 or no-speech above 0.5. These thresholds are heuristic. A Spanish test mistranslation was not flagged for close review. Media lab compares transcripts with human references using word edit distance. Do not use WER as a translation metric.
8. **Media lab → Satellite image change.** Supply two aligned PNG, JPEG or WebP images of the same extent and dimensions, up to 10 MP and 25 MB each. The mask compares mean absolute RGB differences, excluding fully transparent pixels. No registration or radiometric correction. The built-in synthetic example flags 4,800 of 64,000 pixels at threshold 35.
9. **Authenticity.** Browser review compares file digests and lists analyst flags. For a local provenance check install c2pa-python==0.39.2 and run python authenticity.py image.png. An absent manifest does not show manipulation. Optional --model path.onnx --size 224 requires onnxruntime, Pillow and NumPy plus an independently vetted image model expecting RGB float NCHW in [0,1] and two logits ordered original then manipulated. No weights bundled. Only the adapter was tested with a constant-output fixture. No deepfake accuracy claim. Use isolated offline environments for sensitive material.
10. **Ask the case.** Local, limited natural-language filters understand phrases such as “show unreviewed events with shared origins”, “show conflicts” or “weather last 12 hours”. Other words are substring filters. This is not general conversation.
11. **Cited reports.** References map to the evidence register for that report, not stable external IDs. Conflicts and shared origins cite the contributing records. Export with the corresponding case.
12. **Team identity pilot.** For the local team server only, set TRACE_OIDC to a JSON object with issuer, audience and jwks. Use HTTPS issuer and JWKS URLs, a dedicated API audience and RS256 JWT access tokens with iat, exp, sub, trace_case (positive integer), trace_role (reader/editor/auditor). Maximum token age is one hour. The team server validates tokens using jose and ignores static credentials in this mode. Use server-managed claims. No sign-in portal or live organization is provisioned. Workspace, points and logs are scoped by the verified case. Legacy data remains case 1. Back up existing databases before upgrade. Local issuer tests exercise role, scope, expiry and audience, not production certification.
13. **Benchmark.** Media lab has a six-question practice exercise. For a separate assessor run python benchmark.py prepare exercise.json key.json. Keep the key private. Give only the exercise to a reviewer, have them fill answers by ID, lock responses, then run python benchmark.py score completed.json key.json. Save its response digest. The 40 synthetic items sample four task patterns. The key checks prompt integrity, not examiner independence. Independent testing has not been performed.

## Start

Serve this directory's dist folder with `python -m http.server 8080 --bind 127.0.0.1 --directory dist` and visit http://127.0.0.1:8080. For public hosting serve dist over HTTPS. The base app needs no build or API key. Optional integrations are listed in SETUP.md. Run `node test.cjs` with Node 22+ for parser, round-trip, escaping and distance checks.

Choose New case, then + Event, or import a case JSON or GeoJSON FeatureCollection of up to 2,000 Points (25 MB). Example:

```json
{"type":"FeatureCollection","features":[{"type":"Feature","geometry":{"type":"Point","coordinates":[18.43,-33.91]},"properties":{"title":"Synthetic closure","source":"Transit desk","origin":"Port bulletin","time":"2026-06-14T14:00:00Z","layer":"Maritime"}}]}
```

The optional [USGS feed](https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php) replaces the case with a past-day M2.5+ snapshot. Loading it contacts USGS. Source links open external sites. The public application has no persistent case database. Optional flight watch stops on exit. The browser normalizes times to UTC, plots points on a simplified Natural Earth world map, and compares great-circle distance (6,371 km sphere) and absolute time difference against the selected point. Overlapping pins can be selected from the timeline. Do not infer causation from matches.

Select a record to annotate it. Local media review computes SHA-256 over the complete file up to 100 MB and previews browser-supported formats. Within the original record inspector, audio below 15 MB gets a first-channel peak waveform when decodable. Export before closing. JSON includes all events, notes, filenames, review timestamps and digests, never media bytes. Store exports securely. Preserve originals separately. Imported metadata is untrusted. This is an editable research aid, not an authenticated custody log, precision map or forensic validation system.

## Optional local speech processing

Use authorized media only. Install FFmpeg and Python 3.11 in an isolated environment, then `python -m pip install openai-whisper`. The first run downloads the multilingual small model. Attach media to an event and export the case before running:

```sh
python transcribe.py case.json clip.mp4 reviewed.json --english
```

Omit --english for original language transcription. Import reviewed.json. Only events with a matching digest receive timestamped draft notes. Review against the recording before relying on them. Model output can omit or invent speech. Synthetic checks are described below. See [Whisper](https://github.com/openai/whisper).

For an offline CTranslate2 small model directory, install faster-whisper==1.2.1 and av==16.1.0 instead, and set TRACE_WHISPER_MODEL to the local path. The int8 CPU path was exercised on synthetic speech. PyAV 19 failed to decode with this faster-whisper version.

## Public v0.2

Data sources adds observations to a case. The header Import and Load USGS controls replace the case. Repeated additions can duplicate points. Use the graph to select events by their stated origin. Briefing exports the filtered records, including notes, as Markdown. Browser translation and automatic summaries depend on native Translator and Summarizer availability, language packs and device support. No hosted model is provided. AI text is for human review.

- NASA EONET fetches the last point per available event from up to 100 open entries. Polygons are omitted. USGS uses the past-day magnitude 2.5+ feed.
- OpenSky states JSON, NOAA AIS rows (JSON array with LAT, LON, BaseDateTime and MMSI), AISStream PositionReport arrays and recent TLE pairs are imported files. No permanent feed credentials. TLE propagation uses satellite.js with a 14-day age limit. No imagery or independent position validation. Rebuild the browser bundle via npm run orbit.
- STIX 2.1 exchange is limited to Notes referencing Locations with coordinates. Export creation time records generation. The location description carries TraceField event time and origin. External STIX without these fields uses Note creation time as a fallback. Verify timestamps. A STIX parser accepted the test bundle. A running OpenCTI connector was not tested. Use full case JSON for round trips.
- Inspect media at several speeds. Video seeks move by 100 ms, not frame count. Preview contrast does not change saved PNGs. Audio transient suggestions use 10 ms amplitude windows, not a trained classifier. Verify a digest under Data sources. Browser history keeps up to 5,000 case actions. Local history and imported labels are editable.
- Run python media_review.py input.mp4 new_folder with FFmpeg and ffprobe available. It produces stream metadata, audio statistics, a spectrum, a filtered listening copy, sampled PNGs as applicable, and hashes. Only the first minute is analyzed. Keep originals separate. Use trusted local recordings in an isolated environment. Derivatives and metadata can contain private data.

## Local team pilot

Node 22+ with npm ci then npm test. The loopback server uses PGlite with its experimental PostGIS extension. It keeps one workspace per configured case ID (5 MB each) and a GiST point index in TRACE_DB or ~/.tracefield-db. Set TRACE_USERS through a private environment variable containing a JSON array of objects with name, role, token and an integer caseId (legacy default 1). Generate independent tokens per user with a password manager, using 64 random hex characters. Do not commit secrets. Roles are reader, editor and auditor. Editors can load and save. Readers can load. Auditors can inspect the latest 500 audit records only. Run npm run team, open http://127.0.0.1:8080, choose Team and load before saving. Server revision conflicts return HTTP 409. Export local changes before reloading. Forget token reloads the page. Use a fresh browser session for each case. Close the browser session when finished.

The authenticated GET /team/near?lat=0&lon=0&km=100 returns zero-based event indexes using PostGIS geography. The frontend continues to use spherical distances. Server logs cover successful reads, saves, spatial queries and log access. This is a development pilot, not a hosted tenant service. No SSO, encryption at rest, immutable ledger, automated retention or external access is provisioned.

## Validation and limits

Run npm test for the JavaScript suites. Run python -B -m unittest test_media test_benchmark test_live for six more tests and python validation.py samples.json for transcript scoring. The speech fixtures use one synthetic English and one synthetic Spanish sentence. Normalized word edits were 0/13 and 1/15. The Spanish-to-English output rendered a request to review the original report as a request to tell the informer. Do not generalize those results to other languages or recordings. No forensic accuracy claim.

Still outside this release are automated radio ingestion, camera, unattended multi-platform social and transport feeds, web archiving, sanctions and ownership enrichment, direct OpenCTI playbooks, automated multi-provider imagery acquisition, a hosted multi-user database, a general AI copilot and validated visual speech, audiovisual fusion, deepfake or firearm identification. The project does not perform offensive reconnaissance. World boundaries are simplified Natural Earth data via GeoPandas 0.14.4. See dist/satellite-LICENSE.txt for satellite.js.

## Radio scanner v0.3

Open Radio scanner → Try sample. Mark the first announcement, save a note, then add a correction when the inspection moves to 2 PM. The synthetic exercise uses FFmpeg Flite speech. It is separate from the map demo. Each observation records your UTC marking time, not dispatch or incident time. File offsets are relative to the recording. Estimated recording UTC uses the optional start value supplied by the listener. Verify those times against the source.

OpenMHz and Broadcastify open in their own tabs. Feed availability, delay and player restrictions vary. Use the direct player only with authorized browser-compatible HTTPS audio links. It requests media from the provider and does not proxy or record it. Do not paste secrets. Use Disconnect to clear the stream. Local audio up to 100 MB is hashed with SHA-256. Reopen the same file to seek to an imported marker. No automatic scanner transcription, nationwide embedded feed, location inference or background monitoring.

The separate log holds up to 500 entries in memory. Export log and Import log use JSON without audio or stream URLs. The log persists across map case switches within the tab. Confirm the selected event before linking. Linking copies one unverified note, reopens review and leaves the map time and location intact. Later corrections require separate linking. Case export includes linked text only. Contact masking is optional, handles common emails and formatted US phone numbers, and requires manual review. No automatic redaction of names, addresses or audio.

Public directories: [OpenMHz](https://openmhz.com/) and [Broadcastify](https://www.broadcastify.com/listen/). See [provider embedding instructions](https://support.broadcastify.com/hc/en-us/articles/204740035-Embedding-Audio-Feeds-in-Your-Own-Web-Pages).
