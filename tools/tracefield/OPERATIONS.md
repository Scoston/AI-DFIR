# TraceField 0.11 | Deployment and evidence review

[Scheduled collection and key setup](MONITOR.md) · [Live health and alerts](https://tracefield.stephencoston27.chatgpt.site/health.html)

[Public workbench](https://tracefield.stephencoston27.chatgpt.site) · [Basic setup and API keys](SETUP.md) · [Earlier platform comparison](RESEARCH.md)

## Release boundaries

| Priority | Included | Still requires external work |
| --- | --- | --- |
| 1. Operations | Supervised polling, daily log separation, status and retry handling. Team pilot with case roles, optional OIDC gateway and expiry. | An operator-controlled always-on host, identity provider, backup and retention design, load testing and independent security assessment. |
| 2. Intelligence | Telegram import, credentialed API adapters, shared-link and English text matching, source timeline and optional multilingual vector comparison. | Provider credentials, entitlements, validated model weights, language-specific calibration and independent corroboration. |
| 3. Forensics | Automated draft masking, blind exercise preparation and scoring, optional voice, frame and geographic model adapters. | Real-world holdouts, independent forensic examiners and measured accuracy, including demographic, codec and device effects. |

The static public site cannot run local services. It does not collect in the background after a browser exits. The browser retains up to 200 inbox links and 19 prior observations per link. Save evidence separately before clearing a session. The timeline reconstructs retained fields by collection time. It cannot account for missed material or prove who saw a record.

## Telegram

### Import a public channel

1. In Telegram Desktop open an authorized public channel, choose Export chat history and machine-readable JSON. Use the individual channel export. Do not upload a full personal archive.
2. Open **Source review**. Enter the public handle, choose the JSON file and select **Import Telegram**. Review the handle before following source links. It is supplied by the analyst. Files are limited to 10 MB and 10,000 messages. See [Telegram's schema](https://core.telegram.org/import-export).
3. Open Social monitor to review. Import time is the collection time. The original message date remains separate. File references classify attachments without copying their contents. Imported text may contain personal information. Incoming translation stops during import.

### Monitor a channel with permission

1. Use [BotFather](https://t.me/BotFather) to create a dedicated bot for one channel you control or have permission to monitor. Ask its administrator to add it with the minimum necessary rights. Use a dedicated bot without a webhook or competing poller. Advancing its update cursor consumes pending updates for that bot.
2. Store the bot token privately as TRACE_TELEGRAM_TOKEN on the collector host. Never put it into the website, command arguments, source or logs. Telegram's request URL contains the token, so suppress outbound URL logging.
3. With Node.js 22+ in tools/tracefield, replace PublicHandle with the actual handle without @. Run once with `node channels.cjs Telegram PublicHandle telegram.jsonl`. Send a test notice from the authorized channel, edit it and run again. To poll every 120 seconds add `120` after the filename.
4. Import JSONL with the separately recorded digest under **Social monitor → Import a collector log**. Review earlier observations under **Source review**. Retain the cursor alongside the log. A missing file can mean no eligible updates arrived.

The [Bot API](https://core.telegram.org/bots/api#getupdates) delivers new and edited channel posts available to that bot. The adapter filters by public handle, skips personal chats and stores normalized text or captions. It cannot search all Telegram, recover a complete archive or observe every deletion. The browser sample is fictional.

## Dark-web intelligence reports

TraceField provides **local search of approved reports**. Obtain summaries through a licensed intelligence provider or an authorized internal team. Confirm redistribution and retention rights. No Tor connection, forum login, hidden-service crawling, credential lookup or provider subscription is included.

Under Source review choose a STIX 2 bundle containing report objects or a UTF-8 JSON document in the following form. Select Load reports. Search words must all match across fields. The search uses up to 12 terms and displays the first 100 matches. Use Clear reports to discard the in-memory set. Maximum 3,000 reports and 10 MB. Text renders without active links. Do not import passwords, raw dumps, protected personal data or untrusted files that have not been reviewed.

```json
{"reports":[{"id":"TRAIN-1","provider":"Training desk","published":"2026-06-14T12:00:00Z","title":"Harbor supplier mention","summary":"Fictional example for review."}]}
```

A mention is an allegation. Verify it through an independent source before making a claim about a person, supplier or breach.

## Approved source adapters

All credentials stay on your host. Register the relevant application, confirm scope and terms, configure its token through a private environment and make one test call. The adapters read one page and do not refresh credentials. Use a distinct log for each source.

| Source | Example and requirements |
| --- | --- |
| [Facebook Page](https://developers.facebook.com/docs/graph-api/reference/page/posts/) | Use a permitted Page access token with the appropriate read permissions in TRACE_FACEBOOK_TOKEN. Set TRACE_GRAPH_VERSION to the supported version for your app. Run `node channels.cjs Facebook PAGE_ID page.jsonl` with a numeric ID. |
| [Instagram professional account](https://developers.facebook.com/docs/instagram-platform/instagram-api-with-facebook-login/) | Use Facebook Login and an authorized linked professional account. Set TRACE_INSTAGRAM_TOKEN and TRACE_GRAPH_VERSION. Run `node channels.cjs Instagram ACCOUNT_ID instagram.jsonl` with a numeric ID. |
| [TikTok Research](https://developers.tiktok.com/products/research-api) | After approval, obtain a research access token and confirm local storage rights. Set TRACE_TIKTOK_TOKEN. Run `node channels.cjs TikTok weather research.jsonl`. This checks up to 50 results for the preceding seven UTC days. |
| Bluesky, Mastodon, X and YouTube | Follow [the setup guide](SETUP.md). YouTube remains a manual listing search. |

Do not assume general public search access from an account token. New adapters were tested with synthetic responses. Live provider acceptance, costs, term changes and precise scopes must be confirmed for each deployment.

## Supervised collection

Create a private JSON config outside the checkout, for example:

```json
{"provider":"Bluesky","query":"bsky.app","seconds":300,"keyword":"weather"}
```

Run `node supervise.cjs /etc/tracefield/news.json /var/lib/tracefield/news`. Use one protected directory and one process per source. X and TikTok require an additional `"approved":true` only after verifying account costs, licensing and quota. Polling intervals range from 90 to 86,400 seconds. Each UTC day starts a new log. Review health JSON for last success, errors and possible gaps. Preserve digests externally. New daily logs may repeat records. Five consecutive errors stop the process for review. Collection can miss items during bursts. The status file is not an external alerting service.

Linux operators can adapt [tracefield@.service](tracefield@.service) for a dedicated unprivileged tracefield user, Node installed at /usr/bin/node, the workbench files at /opt/tracefield and root-owned configuration in /etc/tracefield. Install the template under /etc/systemd/system, prepare news.json and a protected news.env, then use `systemctl daemon-reload` and `systemctl enable --now tracefield@news` on an authorized host. Check `systemctl status tracefield@news` and monitor health file freshness. This service template has not been installed on the public site.

## Team deployment and retention

Start with the [loopback pilot](SETUP.md#local-app-team-pilot-and-tests). Use synthetic cases until an independent assessment is complete. For gateway mode, configure TRACE_GATEWAY_ORIGIN as the exact HTTPS origin with no trailing slash. Set TRACE_OIDC to a JSON object with issuer, audience and jwks for the organization's identity provider. Use RS256 JWT access tokens for this API with sub, exp, iat, trace_case (positive integer) and trace_role (reader, editor or auditor). Tokens older than one hour are rejected. Map identities and case roles in the provider. Verify the [access token audience](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens).

Keep the Node server on loopback. Configure a trusted same-host OIDC reverse proxy to require sign-in, remove client-supplied X-Forwarded-Access-Token headers, inject its own verified access token, preserve the external Origin and use 127.0.0.1:8080 as upstream Host. Route the entire origin to the server. Open /team-workspace. The Team panel uses the gateway session. Clearing local state does not log out of the provider. Configure sign-out, session expiry and revocation at the gateway. Validate access separation against a test tenant before use.

TRACE_RETENTION_DAYS is disabled by default. Setting an integer from 1 to 3650 enables destructive expiry checks at startup and hourly. Test on a disposable database first. The earlier of the case retain date at 00:00 UTC or days since the last save applies. Expiry clears the stored case and its indexed points and increments the revision. Any held event prevents expiry and blocks subsequent replacement through the team API while enforcement is active. Hold release requires separate administrator review. Existing records without a saved timestamp require migration or resaving. Audit entries, backups, exports, browser copies and collector files are separate. This is logical deletion, without a guarantee of secure erasure. No production retention rule was activated.

### Independent security acceptance

Have an independent reviewer exercise two test tenants, all roles, gateway login and logout, stale revisions, expired tokens, preservation holds, export disclosure, restore procedures and retention across backups. Save the build ID, expected result, actual result and exceptions for each case. Automated fixtures exercise selected controls only.

## Media privacy

Install Tesseract and FFmpeg as described in [Setup](SETUP.md). Use an isolated Python 3.12 environment and a protected copy.

```sh
python -m pip install opencv-python-headless==4.12.0.88 "numpy>=2,<2.3"
python redact_media.py original.png masked.png --box 12 22 140 50
python redact_media.py original.mp4 masked.mp4
```

The script covers frontal-face candidates and detected OCR words with opaque rectangles. A repeatable --box adds fixed x, y, width and height rectangles in pixels. The --skip-ocr option disables text detection. Silent video uses the source's reported frame rate. Timing can change on variable-rate input. The tool emits hashes and counts. Inspect every frame for missed faces, text, reflections, identifying objects and context before disclosure. Keep the original and never rely on this output as an automatic release decision.

## Optional local model review

Use separately reviewed environments and compatible pretrained weights. The adapters do not bundle models. Never install untrusted model code or send case data to a public inference API. Keep untrusted inputs isolated. Record model hashes, preprocessing, label order, calibration and thresholds. Results are standalone research JSON.

- **Narratives.** Install sentence-transformers and NumPy. Stage a multilingual sentence encoder with local safetensors, such as [multilingual MiniLM](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2). Run `python model_review.py narratives social-inbox.json --weights /models/multilingual`. The default 0.82 cosine threshold is exploratory. Up to 500 pairs are returned. Similarity can include disagreement. The browser separately checks shared references and matching English drafts. Neither method proves common authorship, misinformation or source independence.
- **Image geography.** In a separate environment install and stage [GeoCLIP](https://github.com/VicenteVivan/geo-clip) and its required model and gallery files before offline use. Run `python model_review.py location scene.jpg`. Treat the top five candidates as hypotheses, especially for locations absent from reference data. Verify independent public landmarks. Avoid locating private individuals.
- **Image, video and voice screening.** Use compatible local Transformers classification models with safetensors, PyTorch, Pillow, OpenCV, FFmpeg and NumPy. Run `python model_review.py voice clip.wav --weights /models/voice`, `python model_review.py image photo.jpg --weights /models/image` or `python model_review.py video clip.mp4 --weights /models/image`. Voice uses at most 30 seconds at 16 kHz. Video samples approximately one frame per second for up to a minute. Frame results do not evaluate temporal synthesis. A generic classifier cannot establish authenticity. No detector accuracy or real-world localization result is claimed.

## Blind examiner protocol

Prepare a controlled manifest with a header of `file,truth`. Use paths relative to the manifest and labels original or altered. Include negatives with benign recompression and matched positives with documented edits. Separate recording sessions across tuning and holdout sets. Keep the manifest and key away from reviewers.

```sh
python blind_media.py prepare manifest.csv key.json --dest review
python blind_media.py score review/ratings.json key.json
```

The first command creates randomized filenames and copies media without modifying bytes. Check for embedded labels, metadata and contextual hints before the study. Distribute independent copies of review to qualified examiners. Each fills ratings.json with original, altered or abstain. Lock responses independently before scoring. The second command checks media digests and reports false alarms, misses, correct answers, abstentions and a response digest. Compare examiner agreement, report uncertainty by class and capture condition, and measure reviewer time. See [NIST's synthetic content review](https://doi.org/10.6028/NIST.AI.100-4).

## Test evidence

Run npm ci and npm test, then `python -B -m unittest test_media test_live test_benchmark test_review11` with the media dependencies installed. Run the separate provenance and orbit tests described in SETUP.md. Synthetic fixtures covered edited posts, report search, link dependence, proxy request handling, expiry, held cases, OCR masks, audio removal, controlled vector similarity and altered study files. Browser exercises covered the training timeline, filtering and email masking. No production identity system, credentialed social feed, licensed report corpus, pretrained model accuracy study or independent human panel was tested.

## Research preview

See [private storage and assurance testing](study50/README.md). Keep the database, case materials, verification receipts and keys outside dist and Git. The public Site cannot provide private case custody. The standalone assessment runs locally. Exercise the separate encrypted storage module with python -B -m unittest study50.test_vault before evaluation. The team server retains its own access rules.
