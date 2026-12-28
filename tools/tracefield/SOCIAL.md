# Social monitor | TraceField 0.9


**v0.10 update.** See [the setup guide](SETUP.md) for the optional background collector, X recent search and authorized file imports. The current inbox tracks up to five earlier versions of changed items. The remainder of this page records the v0.9 release.
## Critical review

The earlier version could review imported media and translate a recording offline. An investigator still had to find every social post elsewhere. The highest-risk mistake was treating the time and location of a post as the time and location of the underlying event. The new inbox separates discovery from case evidence. A second risk is circular reporting. Five posts can point to one video.

## Collection and scope

- [Bluesky](https://endpoints.bsky.app/) reads the latest public account feed page, up to 25 results, excluding replies. Reshares resolve to the original post when available.
- [Mastodon](https://docs.joinmastodon.org/methods/timelines/) reads up to 20 hashtag results from mastodon.social. Results reflect that server's view of the network and access rules.
- [YouTube](https://developers.google.com/youtube/data/reference/rest/v3/search/list) searches up to ten currently live video listings on demand. Use your own browser key restricted to YouTube Data API v3 and the exact site origin. Search consumes [quota](https://developers.google.com/youtube/data/determine_quota_cost). Requests send the query and key to Google. The application excludes the key from saved results. Clear the field after use.
- Select **Watch every 90 s** for one Bluesky or Mastodon query at a time. It stops on failure or a query change. Hidden tabs skip polls. A busy feed can outrun this window. Read the last successful collection timestamp before drawing conclusions. Stop watching before switching sources.
- Filter for video and live listings. Follow the source link to check availability. The footage viewer accepts authorized direct HTTPS streams supported by your browser. Platform web pages are not direct streams. The viewer contacts the provider and does not archive video. Do not paste private stream tokens.

**Review** the source text, author, publication time and collection time. A live listing is a snapshot of provider status. A video flag can also refer to a short looping animation. The inbox keeps the first observed item per URL while retained, up to 200. Edits under the same URL are not tracked. Export the inbox separately for a working copy. Exported text and links contain potentially sensitive information. A JSON export cannot prove authenticity or preserve deleted footage.

**Promote to Explorer** only after checking coordinates independently. Record the basis, for example a street sign and a second geographic reference. The resulting event uses the publication timestamp and starts unreviewed. Correlate with original sources using Evidence lineage. Analyze an authorized media copy in Media lab to obtain a digest. Keep the original recording, translation and interpretation distinct.

## Live English

1. Choose a source language for untagged posts. A declared post language takes priority. To override it, copy the original into the text box and translate manually.
2. Select **On device** where the [browser Translator API](https://developer.chrome.com/docs/ai/translator-api) supports the language pair. A model download may be needed. Alternatively, explicit consent enables [MyMemory](https://mymemory.translated.net/doc/spec.php) for public text only. The GET request exposes text to the service and potentially its logs. The limit is 500 UTF-8 bytes per item. Provider quotas also apply.
3. Enable incoming translation before fetching new posts. It works on newly admitted items. A failure stops automatic translation. Changing language or engine disables it. Verify names, numbers, negation and place names against the original before use.
4. **Start local microphone** requires microphone permission and [local speech language packs](https://developer.mozilla.org/en-US/docs/Web/API/SpeechRecognition/install_static). It produces draft captions for microphone input on compatible devices. It stops when leaving the panel. It does not listen to third-party players or capture other tabs.

### Local audio pipeline

Use a local multilingual faster-whisper model directory (for example small), Python, NumPy, FFmpeg and the faster-whisper dependencies described in the README. [Whisper model guidance](https://github.com/openai/whisper#available-models-and-languages) explains translation limitations. Avoid English-only and turbo models. For an authorized audio input, replace the file below with a supported local or live source.

```sh
ffmpeg -nostdin -loglevel error -re -i authorized.wav -vn -ar 16000 -ac 1 -f s16le - | python live_english.py /path/to/multilingual-small --language es --seconds 6
```

Use -re for file playback simulation only. The program prints English JSON lines with relative media times. Six seconds of buffering plus inference time is the default. Segment boundaries can split words and a slow CPU may fall behind. Preserve the original separately. The browser does not ingest this output automatically.

## Verification and open work

Run npm test and python -B -m unittest test_benchmark test_media test_live. Preview requests returned 25 Bluesky and 20 Mastodon entries. The opt-in service translated a synthetic Spanish harbor alert. Unit fixtures cover live listing filtering, unsafe URL rejection, deduplication, bounded retention, original text, location checks and chunk timing with a stub. No production YouTube key, speech device or live multilingual model was used for validation.

Priority order for further investment:

1. **Capture integrity.** Retain provider revisions and deletion history where permitted, source snapshots, independent hashes and verified capture times. Measure missed posts during bursts and outages.
2. **Coverage.** Additional platform APIs, authenticated server ingestion, durable monitoring and alerts need approved access, retention rules and operational ownership. X, Facebook, Instagram, TikTok and private groups have no direct connector here.
3. **Language quality.** Benchmark representative dialects, noisy audio and overlapping speakers with bilingual reviewers. Track delay, omitted words, numbers and negation errors before relying on captions.
4. **Case governance.** Enforce access controls, retention and redaction across derived records before shared sensitive use. See [the prior comparison](RESEARCH.md) for additional open GIS and forensic validation needs.
