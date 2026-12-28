# TraceField | OSINT review workbench v0.3

[Open the hosted workbench](https://tracefield.stephencoston27.chatgpt.site)

Use the synthetic harbor exercise to compare three reports. The ferry desk cites the port bulletin. The swell advisory comes from a separate desk and provides context, not proof of the closure. Change the radius to 75 km and see which report remains. The original source field is analyst supplied, defaults to the source label, and compares trimmed, lowercased strings. Unique labels are not proof of independent observations.

## Start

Serve this directory's dist folder with `python -m http.server 8080 --bind 127.0.0.1 --directory dist` and visit http://127.0.0.1:8080. For public hosting serve dist over HTTPS. No build or API keys. Run `node test.cjs` with Node 22+ for parser, round-trip, escaping and distance checks.

Choose New case, then + Event, or import a case JSON or GeoJSON FeatureCollection of up to 2,000 Points (25 MB). Example:

```json
{"type":"FeatureCollection","features":[{"type":"Feature","geometry":{"type":"Point","coordinates":[18.43,-33.91]},"properties":{"title":"Synthetic closure","source":"Transit desk","origin":"Port bulletin","time":"2026-06-14T14:00:00Z","layer":"Maritime"}}]}
```

The optional [USGS feed](https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php) replaces the case with a past-day M2.5+ snapshot. Loading it contacts USGS. Source links open external sites. No background collection or application database. The browser normalizes times to UTC, plots points on a simplified Natural Earth world map, and compares great-circle distance (6,371 km sphere) and absolute time difference against the selected point. Overlapping pins can be selected from the timeline. Do not infer causation from matches.

Select a record to annotate it. Local media review computes SHA-256 over the complete file up to 100 MB and previews browser-supported formats. Audio below 15 MB gets a first-channel peak waveform when decodable. Export before closing. JSON includes all events, notes, filenames, review timestamps and digests, never media bytes. Store exports securely. Preserve originals separately. Imported metadata is untrusted. This is an editable research aid, not an authenticated custody log, precision map or forensic validation system.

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

Node 22+ with npm ci then npm test. The loopback server uses PGlite with its experimental PostGIS extension. It keeps a single shared case (5 MB limit) and a GiST point index in TRACE_DB or ~/.tracefield-db. Set TRACE_USERS through a private environment variable containing a JSON array of objects with name, role and token. Generate independent tokens per user with a password manager, using 64 random hex characters. Do not commit secrets. Roles are reader, editor and auditor. Editors can load and save. Readers can load. Auditors can inspect the latest 500 audit records only. Run npm run team, open http://127.0.0.1:8080, choose Team and load before saving. Server revision conflicts return HTTP 409. Export local changes before reloading. Forget token clears the credential, not the current workspace. Close the browser session when finished.

The authenticated GET /team/near?lat=0&lon=0&km=100 returns zero-based event indexes using PostGIS geography. The frontend continues to use spherical distances. Server logs cover successful reads, saves, spatial queries and log access. This is a development pilot, not a hosted tenant service. No SSO, encryption at rest, immutable ledger, automated retention or external access is provisioned.

## Validation and limits

Run npm test for 53 checks. Run python -B -m unittest test_media for two more tests and python validation.py samples.json for transcript scoring. The speech fixtures use one synthetic English and one synthetic Spanish sentence. Normalized word edits were 0/13 and 1/15. The Spanish-to-English output rendered a request to review the original report as a request to tell the informer. Do not generalize those results to other languages or recordings. No forensic accuracy claim.

Still outside this release are automated radio ingestion, camera, social and transport feeds, web archiving, sanctions and ownership enrichment, direct OpenCTI playbooks, imagery, a hosted multi-user database, a general AI copilot and validated visual speech, audiovisual fusion, deepfake or firearm identification. The project does not perform offensive reconnaissance. World boundaries are simplified Natural Earth data via GeoPandas 0.14.4. See dist/satellite-LICENSE.txt for satellite.js.

## Radio scanner v0.3

Open Radio scanner → Try sample. Mark the first announcement, save a note, then add a correction when the inspection moves to 2 PM. The synthetic exercise uses FFmpeg Flite speech. It is separate from the map demo. Each observation records your UTC marking time, not dispatch or incident time. File offsets are relative to the recording. Estimated recording UTC uses the optional start value supplied by the listener. Verify those times against the source.

OpenMHz and Broadcastify open in their own tabs. Feed availability, delay and player restrictions vary. Use the direct player only with authorized browser-compatible HTTPS audio links. It requests media from the provider and does not proxy or record it. Do not paste secrets. Use Disconnect to clear the stream. Local audio up to 100 MB is hashed with SHA-256. Reopen the same file to seek to an imported marker. No automatic scanner transcription, nationwide embedded feed, location inference or background monitoring.

The separate log holds up to 500 entries in memory. Export log and Import log use JSON without audio or stream URLs. The log persists across map case switches within the tab. Confirm the selected event before linking. Linking copies one unverified note, reopens review and leaves the map time and location intact. Later corrections require separate linking. Case export includes linked text only. Contact masking is optional, handles common emails and formatted US phone numbers, and requires manual review. No automatic redaction of names, addresses or audio.

Public directories: [OpenMHz](https://openmhz.com/) and [Broadcastify](https://www.broadcastify.com/listen/). See [provider embedding instructions](https://support.broadcastify.com/hc/en-us/articles/204740035-Embedding-Audio-Feeds-in-Your-Own-Web-Pages).
