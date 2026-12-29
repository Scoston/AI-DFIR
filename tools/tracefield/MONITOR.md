# TraceField public collection

[Health and alerts](https://tracefield.stephencoston27.chatgpt.site/health.html) · [Status JSON](https://tracefield.stephencoston27.chatgpt.site/api/health) · [Runner](https://github.com/Scoston/AI-DFIR/actions/workflows/tracefield-collect.yml) · [Public checkpoint](https://github.com/Scoston/AI-DFIR/blob/tracefield-data/tracefield-public.json)

GitHub Actions on main checks for due sources at minutes 07, 22, 37 and 52 UTC each hour. The browser can be closed. GitHub can delay or skip runs and can disable schedules after 60 days of public repository inactivity. Inspect Actions and re-enable the workflow if needed. Use Run workflow on main to recover. Review any failed steps before retrying. No continuous stream or guaranteed delivery time.

| Minutes | Public sample |
|---|---|
|15|USGS M2.5+ past day, active NWS alerts at Daytona Beach, adsb.lol aircraft count within 25 NM of the Daytona point (ODbL 1.0)|
|30|Bluesky bsky.app author feed and Mastodon.social weather tag timestamps|
|60|NASA EONET open events, up to 100|
|180|CelesTrak stations and six SEC EDGAR issuer submissions (8-K, 10-K and amendments)|
|360|NASA GIBS dated VIIRS tile fingerprint, optional YouTube NASA live search|
|720|OpenAI GPTBot and OAI-SearchBot network ranges|

Intervals are minimum targets subject to scheduler timing and backoff. A zero count can be valid. Select the source link on the dashboard to inspect coverage. Flight history, a worldwide AIS stream, raw satellite archives, private cases, arbitrary social searches, model calls and credentialed services are outside these public samples. See SETUP.md for interactive inputs. Never put private evidence here.

## Access and maintenance

No provider secret is required for the baseline. Repository Settings → Secrets and variables → Actions → New repository secret accepts TRACE_YOUTUBE_KEY for YouTube Data API v3 or TRACE_ADSB_KEY for optional provider authentication. Restrict each key to its service, apply quotas, rotate by replacing the secret then revoke the old one after verification. Remove the secret to disable. Never commit keys, put them in URLs or expose them in browser code. Review changes on main before merging. Only the read job contacts providers with these keys. The separate publishing job uses the ephemeral repository write token and verifies the saved bytes. Protect the data branch against unrelated writers while allowing the workflow.

The runner restores SQLite tables from the checkpoint, polls fixed URLs, then saves normalized summaries and a compressed history. The active window is 30 days. Git history can retain previous public data indefinitely. D1 on the hosted app caches the latest validated view on demand for two minutes, plus any upstream CDN delay. On origin failure inspect the delayed flag and last good time. A GET to /api/health reads this view. Public collection writes are disabled. Static file hosting alone cannot serve this endpoint.

Check failed sources, recovery events, changed SEC filings, severe or extreme local alerts and individual USGS events at M6+ in the rolling window. A source is stale 45 minutes after it was due. A heartbeat older than one hour is overdue. The dashboard shows the latest 50 alerts. An independent hourly ChatGPT check can notify the owner even when collection stops. Check the dashboard directly for time-sensitive decisions.

Run npm test with Node 24 and installed dependencies. Keep ops engine, sources, job, sql and tables files synchronized with .github/tracefield on main. Test changes using node ops/check.mjs before deploying. To recover a corrupt checkpoint, validate the last good revision and restore it through a reviewed commit. Check heartbeat, source ages and the next successful publish. The archived v4.0 study remains frozen.

The monitor records each completed cycle as @heartbeat. The rolling window started on 29 December 2026 and includes no estimated observations before instrumentation. A run can finish with zero due feeds or report a failure for an individual source. Compare scheduler run logs with the checkpoint before diagnosing a gap. The endpoint reports observed gaps in monitoring and only shows current, unexpired signals. Never treat the disappearance of an event from the provider window as an official all-clear. The dashboard shows the latest 50 transitions. Archive checkpoint history separately for high-volume audits.

A past rerun uploaded new data while the publish step downloaded an old artifact by name. The workflow now passes the exact artifact ID and rejects a timestamp regression. A repeat on [run 52572605107](https://github.com/Scoston/AI-DFIR/actions/runs/52572605107) used a new ID and matching checksums. [Event fixes](https://github.com/Scoston/AI-DFIR/pull/119) and [heartbeat history](https://github.com/Scoston/AI-DFIR/pull/120) run independent checks before collection.

## 6.0 preview
The four UTC triggers are listed separately. Before publication each checkpoint is restored into clean SQLite and rows compared. Public artifacts have 30-day retention. The current gap contributes to the maximum and count over an hour. Scheduled slots and subsequent actual checks include different populations because manual runs count. GitHub run logs determine trigger type. If the raw copy is older than 25 minutes, the mirror also attempts the public GitHub Contents API. Hold observations beyond their feed interval, during delayed reads, on failures, or past the heartbeat deadline. The separate hourly recovery task can request one rerun of an eligible collector, subject to availability and GitHub permissions. It cannot guarantee the 15-minute cadence. Check provider HTTP 403 responses separately and respect access restrictions.

For an authorized EDGAR operator, the optional GitHub Actions secret TRACE_SEC_CONTACT sets a contact email in the SEC User-Agent only. No operator address is inferred or stored in public records. A 403 is a failed poll, and providing an address does not guarantee access.
