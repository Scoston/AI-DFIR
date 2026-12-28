# TraceField | OSINT review workbench v0.1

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

Omit --english for original language transcription. Import reviewed.json. Only events with a matching digest receive timestamped draft notes. Review against the recording before relying on them. Model output can omit or invent speech. The adapter was tested with a simulated response, not accuracy-tested. See [Whisper](https://github.com/openai/whisper).

## Scope

The prototype implements local review and correlation from the broader OSINT platform proposal. It has no live scanner, flight, maritime or social tracking, OpenCTI graph, PostGIS backend, lip reading, caliber identification, authenticity verdicts or multi-user permissions. The demo is fictional. Map geometry was simplified from Natural Earth 1:110m via GeoPandas 0.14.4.
