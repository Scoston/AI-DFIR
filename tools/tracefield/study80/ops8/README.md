# TraceField checkpoint spool and paired outage test

Python 3.10+ with SQLite. Runs offline. Use the collector's own trusted checkpoint copies from one continuous branch history. A public health response alone lacks the compressed tables needed for replay.

```sh
python -B -m unittest -v
python -B experiment.py
python -B archive.py private.db /path/to/tracefield-public.json --queue-only
python -B archive.py private.db
python -B archive.py private.db /path/to/older-checkpoint.json
```

Run the enqueue command after each verified publication and the drain command after restart. Store private.db and its WAL files on a persistent local volume with restricted permissions. Back up through SQLite's backup API. Keep a separate immutable receipt for each SHA-256 to detect privileged rewrites. The local checksum detects changes relative to the stored digest and cannot establish who collected the material.

The spool preserves exact snapshot bytes, local receipt time and digest. Replay merges archived history by original row ID, in one transaction per checkpoint. The same bytes are idempotent. A conflicting record rolls back the entire snapshot and leaves it pending for investigation. Isolate divergent histories in separate databases. Earlier authentic checkpoints can fill missing archive history without replacing the latest observed state. No observations are created for times when no collection occurred. Missing ranges are half-open UTC millisecond pairs aligned to quarter-hours starting at minute 07. The first partial window and current window are excluded. Feed eligibility requires a current heartbeat (at most 60 minutes), an eligible feed and its own due time plus two minutes. Use --at with an epoch millisecond value for replay on a fresh database. Do not mix future snapshots into that replay.

## RQ14 and RQ15

The paired stress test repeats deterministic outages over 2,880 simulated quarter-hours. For RQ14 the primary misses the first eight windows daily. An alternate misses windows 6 and 7 (zero-based), or shares all primary outages. Combined theoretical coverage rises from 2,640 to 2,820 windows only with partial overlap. This is an upper bound assuming immediate successful recovery, without queue latency, activation thresholds or publication contention.

For RQ15 the filing source misses the first 12 windows daily. An equivalent fallback misses windows 10–13 or shares the primary outages. The selector returns an eligible source for 2,820 vs 2,520 windows with partial overlap. Fully shared outages yield no gain in either test. An always-available price feed contributes zero filing coverage. The contract is operator-supplied and must identify the same issuer, filing type, time scope, provenance requirements and permitted use. Selection does not validate the contents of a filing or guarantee identical versions.

These scenarios test logic under specified assumptions. They estimate neither real-world failure rates nor live agreement. No provider was queried, no SEC cooldown was bypassed and no scheduler was provisioned. A production trial still requires a separately operated host, an authorized equivalent filing provider, recorded checkpoint comparisons, conflict checks and measured delivery lags.

Software Apache-2.0. Original report and results CC BY 4.0.
