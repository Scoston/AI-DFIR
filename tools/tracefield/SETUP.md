# TraceField setup and provider access

[Scheduled collection and key setup](MONITOR.md) · [Live health and alerts](https://tracefield.stephencoston27.chatgpt.site/health.html)

[API and file directory](https://tracefield.stephencoston27.chatgpt.site/feeds.html) · [Flights](https://tracefield.stephencoston27.chatgpt.site/#flights) · [Satellite downloads](https://tracefield.stephencoston27.chatgpt.site/feeds.html#space)

December 29, 2026 · The public app opens with training data. Choose New case before adding real events. Regional flight snapshots use adsb.lol (ODbL 1.0). Only a rounded area and radius are required. The server may cache responses for 45 seconds. Start watch refreshes every three minutes until hidden, stopped or interrupted. Explorer receives a static copy only upon request. For a file-only host use Open current JSON and Load saved snapshot. Static hosting alone cannot run /api/flights. For an isolated local deployment use the team server with the setup in OPERATIONS.md or run node build-air.mjs in the hosted project with its worker manifest. Never serve private project files as the public root.

Ship tracking accepts NOAA CSV, AISHub format=1 JSON and legacy AISStream files. [AISStream](https://aisstream.io/) no longer issues keys and ends service on December 31, 2026. [AISHub](https://www.aishub.net/api) requires separate access. Authorization and credentials stay with the operator. The archived v4 study is unchanged.

See [v0.11 operations](OPERATIONS.md) for Telegram, local report search, optional credentialed collectors, sign-in, retention and media review.
[Launch the public workbench](https://tracefield.stephencoston27.chatgpt.site) and choose **Setup & access**. The first exercise requires no credentials. In **Social monitor** choose **Try sample**, type `puerto` in Keyword alert and check for one match. Use **Clear** before real work.

## What you need

| Goal | Required | First check |
| --- | --- | --- |
| Explorer, link analysis, case desk, local media review | Modern browser | Open the synthetic case and export a copy |
| Public social posts | Internet and public provider access | Bluesky handle `bsky.app` or Mastodon tag `weather`, then Fetch latest |
| YouTube live listings | Google project with a restricted browser key | Follow the next section |
| Satellite orbits | Internet for CelesTrak or local GP JSON/TLE file | Satellite globe → Load active satellites |
| Historical satellite comparison | Internet for NASA GIBS | Media lab → Historical imagery → Load and compare dates |
| Radio and video | Provider access and an authorized source | Open a directory or load a compatible direct HTTPS stream |
| English drafts | Compatible browser language packs or explicit opt-in for MyMemory | Translate the Spanish sample |
| Background polling | Node.js 22+ on a machine you operate | Start with a single Bluesky request |
| X recent search | Node.js plus approved X developer access and bearer token | Review cost before running a single query |
| Facebook, Instagram, TikTok | Approved local API access or normalized JSON | See OPERATIONS.md |
| Offline evidence tools | Only the components for the task below | Run `python check_setup.py` locally |

## YouTube Data API v3

1. Sign in to [Google Cloud Console](https://console.cloud.google.com/). Use the project picker to select a project you control or create a dedicated TraceField project. Confirm the project name before proceeding.
2. Open [YouTube Data API v3](https://console.cloud.google.com/apis/library/youtube.googleapis.com) in that project. Select **Enable**. If it already says **Manage**, the API is enabled.
3. Open **APIs & Services → [Credentials](https://console.cloud.google.com/apis/credentials) → Create credentials → API key**. Create a standard key for public search. This integration does not require an OAuth client, account access or a service account.
4. Edit the key. Under **Application restrictions** select **Websites**. Add only the exact origin where you run TraceField. For this public deployment enter `https://tracefield.stephencoston27.chatgpt.site/*`. For local testing use a different key restricted to `http://127.0.0.1:8080/*`. Avoid wildcard subdomains and unrestricted keys.
5. Under **API restrictions** choose **Restrict key** and select only **YouTube Data API v3**. Save and allow a few minutes for changes. Review quotas and usage in the project. Never share the key in issues, chat, screenshots, source code or exports.
6. In TraceField select **Setup & access → Open YouTube search**. Enter a topic such as `weather`, paste the restricted key into the password field and select **Fetch latest**. The field clears when a request starts. The request goes directly to Google. A browser key can be inspected in the browser and network logs. For sensitive deployments use a dedicated origin you control.
7. Check the returned count and click an original link. The app requests up to ten currently live listings per manual search. Zero matches can be valid. YouTube is excluded from automatic polling and the background collector. The viewer does not accept YouTube watch pages as direct video streams or archive their audio.
8. When finished, clear the inbox. Review any copies in exports and cases against [YouTube developer policies](https://developers.google.com/youtube/terms/developer-policies), including refresh and deletion requirements. TraceField does not automatically purge exported files. Rotate an exposed key and disable unused credentials in Google Cloud.

| Symptom | Check |
| --- | --- |
| Missing key | Paste the key again for each search |
| HTTP 400 | Check the selected project, copied key and query |
| HTTP 403 | Verify API enablement, website origin including scheme and port, API restriction and available quota |
| Quota exceeded or 429 | Stop searching and inspect usage and reset time. Check for other consumers of the key |
| Browser request fails | Verify the network and browser permit requests to Google with the site origin. Keep restrictions enabled |

Google references include [getting started](https://developers.google.com/youtube/data/getting-started), [website and API restrictions](https://docs.cloud.google.com/api-keys/docs/add-restrictions-api-keys), [live search parameters](https://developers.google.com/youtube/data/reference/rest/v3/search/list) and [quota costs](https://developers.google.com/youtube/data/determine_quota_cost).

## Social sources and continuous polling

[Bluesky](https://endpoints.bsky.app/) uses a public account handle. [Mastodon](https://docs.joinmastodon.org/methods/timelines/) uses one public hashtag on mastodon.social. Browser watch runs every 90 seconds while visible. Automatic translation sends public text off device only when MyMemory is selected and confirmed. Stop the watch before changing sources.

For a browser-independent collector, install [Node.js](https://nodejs.org/en/download) 22 or newer and [Git](https://git-scm.com/downloads). From a terminal run the following commands. Skip cloning if you have the current checkout.

```sh
git clone --depth 1 --branch feature/tracefield https://github.com/Scoston/AI-DFIR.git
cd AI-DFIR/tools/tracefield
node --version
node collector.cjs Bluesky bsky.app bluesky.jsonl
node collector.cjs Mastodon weather weather.jsonl 300 storm
```

The first request runs once. The second repeats every 300 seconds until Ctrl+C or an error. Each console line reports new or revised records, keyword hits and the latest SHA-256 digest. Keyword matching does not limit collection. Use one writer per file. Store logs outside your public site and repository in a private directory. Preserve the latest digest separately after checking each run. No provider credentials go into the log.

Use **Social monitor → Import a collector log or authorized posts**. Select the JSONL log, enter the separately retained final digest and click **Inspect and import**. Chain verification detects inconsistent records and checks the supplied digest. Without a trusted, separate digest, a rewritten log could pass. This checks the observation log only. It cannot verify authorship, whether the story is true or whether a provider omitted posts.

Each request checks only the latest page. Bursts, outages and deleted items can be missed. The collector exits on errors or at 10 MB or 10,000 entries. Rotate files before that point. For unattended use, configure your own service supervisor, retention, restart delays and alert routing. Keep the machine running. No hosted background job starts with the website.

### Optional X recent search

1. Read [X developer access](https://docs.x.com/fundamentals/developer-portal) and [recent search](https://docs.x.com/x-api/posts/search-recent-posts). Register a developer account and create an app in the [developer console](https://console.x.com/). Confirm recent-search entitlement, usage limits, available credits and cost. Approval and charges depend on the account.
2. From the app's credentials obtain an app-only bearer token. Store it in a secret manager. Inject it as `TRACE_X_TOKEN` into the collector process. The collector reads the environment directly. It does not load .env files. Never enter this token in the public website.
3. Run `node collector.cjs X "weather -is:retweet" x.jsonl` after confirming costs. This requests up to 25 recent posts once. Review output before considering polling. Remove the environment variable when finished. A 401 or 403 warrants checking credentials and entitlement. Respect rate limits.

### Authorized file imports

[Meta Content Library](https://developers.facebook.com/documentation/meta-content-library) and [TikTok Research API](https://developers.tiktok.com/products/research-api) have separate access rules. Access to a research environment does not automatically permit exporting data. Use only records you have permission to transfer and retain. Convert those records into this UTF-8 JSON shape. Raw platform exports need mapping. The sample is fictional.

```json
{"posts":[{"type":"Training","author":"Harbor desk","kind":"Post","link":"https://example.invalid/notice","time":"2026-06-14T15:00:00Z","collected":"2026-06-14T15:01:00Z","text":"The training port is closed until noon.","language":"en"}]}
```

Accepted types include Training, Bluesky, Mastodon, X, Facebook, Instagram, TikTok and Other. Use Post, Image, Video or Live listing for kind. Specify publication and observation timestamps with time zones. Keep original URLs free of credentials. This import accepts source fields only. The browser retains 200 links with up to 19 earlier observations per link. Preserve original files separately. The count export omits post text, names and URLs. Check small counts for disclosure risk.

## Imagery, radio and language

- [NASA EOSDIS GIBS](https://nasa-gibs.github.io/gibs-api-docs/) serves two dated MODIS Terra true-color tiles for a selected location. Open Media lab, expand Historical imagery and choose two dates. A request discloses tile area and dates to NASA. Export tile references to keep URLs, geographic bounds and image digests. Verify clouds, missing data and seasons before interpreting differences. Use [Copernicus Browser](https://documentation.dataspace.copernicus.eu/Applications/Browser.html) separately for other imagery and load authorized aligned exports through the image comparison tool.
- [CelesTrak](https://celestrak.org/NORAD/documentation/gp-data-formats.php) supplies public orbital elements. Load the active feed manually. The initial globe uses synthetic objects. Enter an observer or grant optional location access. An orbit estimate cannot establish that an image was taken.
- Radio scanner opens [OpenMHz](https://openmhz.com/) and [Broadcastify](https://www.broadcastify.com/listen/). Choose an available feed from the provider. Provider access, registration and subscriptions vary. Use a browser-supported authorized HTTPS stream in the direct player. No scanner hardware or provider password is requested by TraceField.
- [On-device translation](https://developer.chrome.com/docs/ai/translator-api) depends on desktop browser support, storage and language packs. Select the source language and translate one sample first. Microphone captions require local recognition, a supported language pack and permission. [MyMemory](https://mymemory.translated.net/doc/spec.php) is an opt-in alternative for public text up to 500 UTF-8 bytes per request. Never send private case details or credentials.

## Local media tools

Run these commands inside `tools/tracefield`. Install [Python](https://www.python.org/downloads/) 3.11 or 3.12, [FFmpeg and ffprobe](https://ffmpeg.org/download.html) for audio/video review and [Tesseract](https://github.com/tesseract-ocr/tessdoc/blob/main/Installation.md) with the needed language data for OCR. Add the executables to PATH. Use an isolated environment. Windows users can activate with `.venv\Scripts\Activate.ps1` in PowerShell instead of the activation command below.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install c2pa-python==0.39.2 numpy
python check_setup.py
ffmpeg -version
ffprobe -version
tesseract --list-langs
python authenticity.py original.jpg --ocr eng > report.json
python media_review.py original.mp4 new_review_folder
```

Use your own copies and unused output names. Select the original image and report under **Media lab → Signed provenance and OCR**. Match the digest before attaching a finding. [C2PA validation](https://pypi.org/project/c2pa-python/0.39.2/) checks available credentials. Missing credentials do not establish manipulation. Optional image screening uses `python -m pip install onnxruntime Pillow` and an independently vetted compatible binary ONNX model. No trained detector is included.

### Optional Whisper speech processing

Install [faster-whisper](https://github.com/SYSTRAN/faster-whisper) and download the multilingual small model once using the [Hugging Face CLI](https://huggingface.co/docs/huggingface_hub/guides/cli). Check model terms and disk space first. The following commands use a POSIX shell. For PowerShell set `$env:TRACE_WHISPER_MODEL = (Resolve-Path ../whisper-small).Path`.

```sh
python -m pip install faster-whisper==1.2.1 av==16.1.0 huggingface_hub
hf download Systran/faster-whisper-small --local-dir ../whisper-small
export TRACE_WHISPER_MODEL="$PWD/../whisper-small"
python check_setup.py
python video_cues.py original.mp4 ../whisper-small cues.json
python transcribe.py case.json original.mp4 reviewed.json --english
```

First attach the same media to an event and export case.json for the final command. The separate [streaming guide](SOCIAL.md#local-audio-pipeline) covers FFmpeg input and draft English captions. Prefer a multilingual translation-capable model. Test dialects and recording conditions with bilingual reviewers. The local model workflow does not use an OpenAI API key.

## Local app, team pilot and tests

For a standalone local copy run `python -m http.server 8080 --bind 127.0.0.1 --directory dist`. Open [the local site](http://127.0.0.1:8080). Stop this server before starting the team pilot on the same port.

For the team pilot install Node.js 22+ and run `npm ci`. Set `TRACE_DB` to a private data directory outside the checkout. Set `TRACE_USERS` privately to a JSON array containing a name, role, unique 64-character random hex token and positive integer caseId for each account. Supported roles are reader, editor and auditor. Use separate identities for review and approval. See the [team pilot](README.md#local-team-pilot) for details and the optional TRACE_OIDC configuration in the review guide. Run `npm run team`, open the local site and select Team. This pilot is loopback only. Do not expose it directly to the Internet.

For local regression testing install OpenSSL for the temporary signing fixture and run the following in the configured environment.

```sh
npm ci
npm test
python -m pip install sgp4==2.27
python -B -m unittest test_benchmark test_media test_live
python -B provenance_test.py
python -B orbit_check.py
```

## Release review and limits

Preview checks exercised NASA tile acquisition, the comparison mask, YouTube navigation and the missing-key error. The automated suite covers the X response adapter, edited observations, keyword counts, local log writing and integrity checks, including a truncated log with an external digest. No live paid API key was used. The local collector has not undergone a continuous uptime or provider load test.

The next priorities are managed ingestion with retries, gap detection and retention controls, then authenticated multi-user hosting with independent access testing. Full media archiving, independently validated multilingual and forensic accuracy, semantic repost attribution, automatic redaction and deletion compliance across exported copies remain open. See [the comparison](RESEARCH.md) and [social review](SOCIAL.md).
