# Optional daily market context

Uses the [fdnpy](https://github.com/financialdatanet/fdnpy) stock-prices API contract directly from Node 24. No Python installation required. This adds separate daily closes for UNH, T, MSFT, COIN, EFX and MGM. It never changes SEC filing status. Percentage changes compare the two most recent returned closes without adjustments for splits or dividends. They do not establish causation or real-time price movement.

Only enable if your plan allows publishing these summaries in a public Git history. Confirm the request allowance (six requests per due daily cycle). Set Actions repository secret TRACE_FDN_KEY and repository variable TRACE_FDN_PUBLIC=true. Never put the key in source, a URL in the dashboard, or an issue. Authentication is added to the HTTPS request at fetch time. Avoid request tracing. Redirects are rejected. The first subsequent collection requests one page per ticker. Inspect fdn-prefixed entries in tracefield-data/tracefield-public.json under state.marketFeeds and confirm date, sample and ok timestamp. Removing the variable disables requests. Existing public history remains.

Run node .github/tracefield/fdn-test.mjs for offline tests. A fixture pass does not establish subscription access, freshness of live data, or redistribution rights.
